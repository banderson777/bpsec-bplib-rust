//! Optional BPv7 CRC-16/X-25 batch encoding and receive validation on an NVIDIA CUDA device.
//! Only plain payload block bytes enter the device. No security or custody
//! decision, secret key, or protocol parser runs there.
use super::{block_crc16, Bundle, Crc, DecodeProfile, ParsedBundle, X25};
use cudarc::{
    driver::{
        CudaContext, CudaFunction, CudaSlice, CudaStream, DriverError, LaunchConfig, PushKernelArg,
    },
    nvrtc::Ptx,
};
use std::{io, sync::Arc};

#[cfg(not(test))]
use cudarc::driver::sys;

// Override only the test thread's availability and submission results.
#[cfg(test)]
mod sys {
    use cudarc::driver::{sys as driver, DriverError};
    thread_local! {
        pub(super) static MISSING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Pass the trusted library search through unless this test models a missing driver.
    pub(super) unsafe fn is_culib_present() -> bool {
        // SAFETY: the caller requires a trusted system driver search path.
        !MISSING.replace(false) && unsafe { driver::is_culib_present() }
    }

    /// Model a device allocation failure before starting work on the gathered tiles.
    pub(super) fn check_allocation() -> Result<(), DriverError> {
        if FAIL.replace(false) {
            return Err(DriverError(driver::CUresult::CUDA_ERROR_OUT_OF_MEMORY));
        }
        Ok(())
    }
}

const TILE: usize = 64;
const MIN_BYTES: usize = 256 * 1024;
// A receiver validates individual blocks without waiting for more frames.
const MIN_RX_BYTES: usize = 64 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;

/// Advance the uncomplemented remainder by one zero-filled tile. The two
/// byte contributions combine linearly, regardless of the tile contents.
const fn shifts(offset: u32) -> [u16; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u16) << offset;
        let mut j = 0;
        while j < TILE {
            crc = (crc >> 8) ^ X25[crc as u8 as usize];
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static LOW: [u16; 256] = shifts(0);
static HIGH: [u16; 256] = shifts(8);

// Return I/O state to the outduct once the exchange is complete.
fn finish(parts: &[u16], tail: &[u8]) -> u16 {
    let mut crc = u16::MAX;
    for partial in parts {
        crc = LOW[crc as u8 as usize] ^ HIGH[(crc >> 8) as usize] ^ partial;
    }
    for &b in tail {
        crc = (crc >> 8) ^ X25[(crc as u8 ^ b) as usize];
    }
    !crc
}

/// Append two synthetic zero bytes, never the received checksum.
fn finish_check(parts: &[u16], header: &[u8]) -> u16 {
    let rest = &header[parts.len() * TILE..];
    let mut tail = [0u8; TILE + 1];
    tail[..rest.len()].copy_from_slice(rest);
    finish(parts, &tail[..rest.len() + 2])
}

/// Reuse the CUDA context, module and buffers across batches. The ordinary
/// single-bundle codecs never initialize the driver.
pub struct X25Batch {
    device: Option<Device>,
    used_cuda: bool,
}

impl X25Batch {
    /// Select a CUDA device by ordinal. Returns an error when unavailable.
    /// Use this constructor only with a trusted system driver search path.
    pub fn cuda(ordinal: usize) -> io::Result<Self> {
        // SAFETY: load only the CUDA driver installed by the system administrator.
        if !unsafe { sys::is_culib_present() } {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "CUDA driver unavailable",
            ));
        }
        Ok(Self {
            device: Some(Device::new(ordinal).map_err(io::Error::other)?),
            used_cuda: false,
        })
    }

    /// Try device zero, falling back to the existing CPU codec on CPU-only hosts.
    pub fn automatic() -> Self {
        Self::cuda(0).unwrap_or(Self {
            device: None,
            used_cuda: false,
        })
    }

    /// True if the last encode or decode completed a device launch and copy.
    /// A completed checksum calculation does not imply a valid bundle.
    pub fn used_cuda(&self) -> bool {
        self.used_cuda
    }

    /// Decode one two-block BPv7 wire with the same checks as [Bundle::decode].
    /// Only eligible X-25 payload blocks use the device. On driver failure
    /// recompute the entire checksum on CPU and retire this device context.
    /// A checksum mismatch always fails, regardless of which backend ran.
    pub fn decode<'a>(&mut self, wire: &'a [u8]) -> Result<Bundle<'a>, &'static str> {
        self.used_cuda = false;
        let parsed = Bundle::parse_profile(wire, DecodeProfile::TwoBlock, &mut None, false)?;
        parsed.verify(|header| {
            if (MIN_RX_BYTES..=MAX_BYTES).contains(&header.len()) {
                if let Some(device) = self.device.as_mut() {
                    match device.checksum(header) {
                        Ok(value) => {
                            self.used_cuda = true;
                            return value;
                        }
                        Err(_) => self.device = None,
                    }
                }
            }
            block_crc16(header)
        })
    }

    /// Validate an already available group without waiting for network input.
    /// Only return bundles if all pass. Mixed profiles and out-of-budget
    /// groups use the CPU. Each block starts a fresh CRC calculation.
    pub fn decode_batch<'a>(
        &mut self,
        wires: &'a [Vec<u8>],
    ) -> Result<Vec<Bundle<'a>>, &'static str> {
        self.used_cuda = false;
        let scalar = || wires.iter().map(|w| Bundle::decode(w)).collect();
        if wires.len() == 1 {
            return self.decode(&wires[0]).map(|b| vec![b]);
        }
        let Some(device) = self.device.as_mut() else {
            return scalar();
        };
        if wires.is_empty() || wires.len() > 65536 {
            return scalar();
        }
        let mut parsed = Vec::with_capacity(wires.len());
        let mut total = 0;
        for wire in wires {
            let item = Bundle::parse_profile(wire, DecodeProfile::TwoBlock, &mut None, false)?;
            let Some((header, _)) = item.x25 else {
                return scalar();
            };
            if header.len() < TILE || header.len() > MAX_BYTES - total {
                return scalar();
            }
            total += header.len();
            parsed.push(item);
        }
        if total < MIN_RX_BYTES {
            return scalar();
        }
        if device.prepare_checks(&parsed).is_err() {
            self.device = None;
            return scalar();
        }
        self.used_cuda = true;
        let mut parts = device.parts.as_slice();
        parsed
            .into_iter()
            .map(|item| {
                item.verify(|header| {
                    let (current, rest) = parts.split_at(header.len() / TILE);
                    parts = rest;
                    finish_check(current, header)
                })
            })
            .collect()
    }

    /// Encode a batch in input order. Small or oversized batches use the CPU.
    /// On a driver failure discard all partial output and use the CPU for
    /// this and subsequent batches. No process-global selection is changed.
    pub fn encode(&mut self, bundles: &[Bundle<'_>]) -> Vec<Vec<u8>> {
        self.used_cuda = false;
        if let Some(device) = self.device.as_mut() {
            let total = bundles
                .iter()
                .try_fold(0usize, |n, b| n.checked_add(b.payload.len()));
            if matches!(total, Some(MIN_BYTES..=MAX_BYTES))
                && bundles.len() <= 65536
                && bundles.iter().any(|b| b.payload.len() >= TILE)
            {
                match device.encode(bundles) {
                    Ok(wires) => {
                        self.used_cuda = true;
                        return wires;
                    }
                    Err(_) => self.device = None,
                }
            }
        }
        bundles.iter().map(Bundle::encode_with_block_crcs).collect()
    }
}

// Keep the device resources for batched processing.
struct Device {
    stream: Arc<CudaStream>,
    kernel: CudaFunction,
    table: CudaSlice<u16>,
    tiles: Vec<u8>,
    parts: Vec<u16>,
    input: CudaSlice<u8>,
    output: CudaSlice<u16>,
}

impl Device {
    // Initialize the batch processing context.
    fn new(ordinal: usize) -> Result<Self, DriverError> {
        let ctx = CudaContext::new(ordinal)?;
        let stream = ctx.default_stream();
        let module = ctx.load_module(Ptx::from_src(include_str!("x25.ptx")))?;
        let kernel = module.load_function("x25_tiles")?;
        Ok(Self {
            kernel,
            table: stream.clone_htod(&X25)?,
            tiles: Vec::new(),
            parts: Vec::new(),
            input: stream.alloc_zeros(TILE)?,
            output: stream.alloc_zeros(1)?,
            stream,
        })
    }

    // Construct the wire representation used by the peer.
    fn encode(&mut self, bundles: &[Bundle<'_>]) -> Result<Vec<Vec<u8>>, DriverError> {
        self.tiles.clear();
        let mut starts = Vec::with_capacity(bundles.len());
        let mut wires = Vec::with_capacity(bundles.len());
        for bundle in bundles {
            let mut wire = Vec::with_capacity(bundle.payload.len() + 128);
            wire.push(0x9f);
            bundle.append_primary(&mut wire, Crc::X25, 0);
            let start = wire.len();
            bundle.append_payload_body(&mut wire, Crc::X25);
            wire.extend([0x42, 0, 0]);
            let complete = (wire.len() - start) / TILE * TILE;
            if bundles.len() > 1 {
                self.tiles.extend_from_slice(&wire[start..start + complete]);
            }
            starts.push(start);
            wires.push(wire);
        }
        // A single encoded frame is already contiguous. Keep the exact
        // same full-tile boundary and finish its tail on the host below.
        if let [wire] = wires.as_slice() {
            let header = &wire[starts[0]..];
            self.run_tiles(Some(&header[..header.len() / TILE * TILE]))?;
        } else {
            self.run_tiles(None)?;
        }
        let mut parts = self.parts.as_slice();
        for (wire, start) in wires.iter_mut().zip(starts) {
            let blocks = (wire.len() - start) / TILE;
            let (current, rest) = parts.split_at(blocks);
            parts = rest;
            let value = finish(current, &wire[start + blocks * TILE..]);
            let end = wire.len();
            wire[end - 2..].copy_from_slice(&value.to_be_bytes());
            wire.push(0xff);
        }
        Ok(wires)
    }

    /// Pass complete tiles directly from an immutable single frame.
    fn checksum(&mut self, header: &[u8]) -> Result<u16, DriverError> {
        self.run_tiles(Some(&header[..header.len() / TILE * TILE]))?;
        Ok(finish_check(&self.parts, header))
    }

    /// Gather complete tiles only, keeping each frame's tail separate.
    fn prepare_checks(&mut self, parsed: &[ParsedBundle<'_>]) -> Result<(), DriverError> {
        #[cfg(test)]
        sys::check_allocation()?;
        self.tiles.clear();
        for item in parsed {
            let (header, _) = item.x25.expect("validated X-25 profile");
            self.tiles
                .extend_from_slice(&header[..header.len() / TILE * TILE]);
        }
        self.run_tiles(None)
    }

    /// Borrow a single frame directly or upload gathered batch tiles.
    fn run_tiles(&mut self, received: Option<&[u8]>) -> Result<(), DriverError> {
        let tiles = received.unwrap_or(&self.tiles);
        debug_assert!(tiles.len().is_multiple_of(TILE));
        let count = tiles.len() / TILE;
        debug_assert!(count > 0);
        if self.input.len() < tiles.len() {
            self.input = self.stream.alloc_zeros(tiles.len())?;
            self.output = self.stream.alloc_zeros(count)?;
        }
        self.parts.resize(count, 0);
        let mut input = self.input.slice_mut(..tiles.len());
        self.stream.memcpy_htod(tiles, &mut input)?;
        let mut output = self.output.slice_mut(..count);
        let n = count as u32;
        // SAFETY: the input is exactly n contiguous 64-byte tiles, the
        // table is 256 u16 entries, and output holds n u16 values. MAX_BYTES
        // plus at most 65536 CBOR headers fits the kernel's 32-bit count.
        // The kernel bounds-checks every thread. All copies use this stream.
        unsafe {
            self.stream
                .launch_builder(&self.kernel)
                .arg(&mut input)
                .arg(&self.table)
                .arg(&mut output)
                .arg(&n)
                .launch(LaunchConfig::for_num_elems(n))?;
        }
        self.stream.memcpy_dtoh(&output, &mut self.parts)?;
        self.stream.synchronize()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise the same host combination logic on machines without a GPU.
    #[test]
    fn tile_remainders_match_serial_for_every_tail() {
        let input: Vec<u8> = (0..8 * TILE).map(|i| (i ^ (i >> 4)) as u8).collect();
        for len in 0..=input.len() {
            let bytes = &input[..len];
            let (chunks, tail) = bytes.as_chunks::<TILE>();
            let partials: Vec<_> = chunks
                .iter()
                .map(|chunk| {
                    chunk
                        .iter()
                        .fold(0u16, |crc, &v| (crc >> 8) ^ X25[(crc as u8 ^ v) as usize])
                })
                .collect();
            assert_eq!(
                finish(&partials, tail),
                super::super::crc16(bytes.iter().copied())
            );
        }
    }

    /// Include empty, mixed-width and unaligned payloads and reuse larger buffers.
    #[test]
    fn batch_wire_matches_scalar_in_input_order() {
        use crate::bundle::Ipn;
        let data: Vec<u8> = (0usize..524_288).map(|i| (i ^ (i >> 10)) as u8).collect();
        let sizes = [
            0, 1, 23, 24, 55, 56, 63, 64, 65, 255, 256, 8191, 65535, 65536, 300001,
        ];
        let bundles: Vec<_> = sizes
            .into_iter()
            .enumerate()
            .map(|(i, n)| Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: None,
                sequence: i as u64,
                creation_time_ms: 42,
                lifetime_ms: 1000,
                payload: &data[..n],
            })
            .collect();
        let mut encoder = X25Batch::automatic();
        let available = encoder.device.is_some();
        for batch in [&bundles[..], &bundles[14..], &bundles[..2], &bundles[2..2]] {
            let wires = encoder.encode(batch);
            assert_eq!(wires.len(), batch.len());
            assert_eq!(
                encoder.used_cuda(),
                available && batch.iter().any(|b| b.payload.len() >= MIN_BYTES)
            );
            for (wire, original) in wires.iter().zip(batch) {
                assert_eq!(wire, &original.encode_with_block_crcs());
                assert_eq!(&Bundle::decode(wire).unwrap(), original);
            }
        }
    }

    // Build a representative input for the surrounding protocol checks.
    fn sample(payload: &[u8], sequence: u64) -> Bundle<'_> {
        use crate::bundle::Ipn;
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: None,
            sequence,
            creation_time_ms: 42,
            lifetime_ms: 1000,
            payload,
        }
    }

    // Compare a single encoding after a batch against the scalar path and verify it skips gathering.
    #[test]
    fn singleton_encode_skips_gather_after_batch_and_matches_scalar() {
        let data = vec![0x57; MIN_BYTES + TILE];
        let mut codec = X25Batch::automatic();
        let available = codec.device.is_some();
        let pair = [sample(&data, 1), sample(&data, 2)];
        let encoded = codec.encode(&pair);
        assert_eq!(codec.used_cuda(), available);
        assert_eq!(codec.decode_batch(&encoded).unwrap(), pair);
        for tail in 0..TILE {
            let one = sample(&data[..MIN_BYTES + tail], tail as u64);
            let expected = one.encode_with_block_crcs();
            assert_eq!(codec.encode(&[one]), [expected]);
            assert_eq!(codec.used_cuda(), available);
            if let Some(device) = &codec.device {
                assert!(device.tiles.is_empty());
            }
        }
    }

    // Compare individual and grouped reception with scalar processing at every tile tail.
    #[test]
    fn receive_single_and_group_match_scalar_across_every_tile_tail() {
        let data: Vec<u8> = (0..MIN_RX_BYTES + TILE)
            .map(|i| (i ^ (i >> 8)) as u8)
            .collect();
        let mut codec = X25Batch::automatic();
        let available = codec.device.is_some();
        let wires: Vec<_> = (0..TILE)
            .map(|i| sample(&data[..MIN_RX_BYTES + i], i as u64).encode_with_block_crcs())
            .collect();
        for wire in &wires {
            assert_eq!(codec.decode(wire), Bundle::decode(wire));
            assert_eq!(codec.used_cuda(), available);
        }
        for group in [&wires[..], &wires[1..3], &wires[..1]] {
            let checked = codec.decode_batch(group).unwrap();
            assert_eq!(checked.len(), group.len());
            assert_eq!(codec.used_cuda(), available);
            for (bundle, wire) in checked.iter().zip(group) {
                assert_eq!(bundle, &Bundle::decode(wire).unwrap());
            }
        }
        // Reuse the same context for both directions after a larger launch.
        let bundles = [
            sample(&data, 3),
            sample(&data, 4),
            sample(&data, 5),
            sample(&data, 6),
        ];
        let encoded = codec.encode(&bundles);
        assert_eq!(codec.used_cuda(), available);
        assert_eq!(codec.decode_batch(&encoded).unwrap(), bundles);
        assert_eq!(codec.used_cuda(), available);
    }

    /// Missing drivers must leave a usable CPU codec. When a device is present,
    /// simulate allocation failure and recheck the complete group on the CPU.
    #[test]
    fn device_failure_keeps_crc_validation() {
        sys::MISSING.set(true);
        assert!(matches!(X25Batch::cuda(0), Err(e) if e.kind() == io::ErrorKind::NotFound));
        let mut codec = X25Batch::automatic();
        let payload = vec![0x45; MIN_RX_BYTES];
        let mut wires = [
            sample(&payload, 1).encode_with_block_crcs(),
            sample(&payload, 2).encode_with_block_crcs(),
        ];
        assert_eq!(codec.decode_batch(&wires).unwrap().len(), 2);
        let active = codec.device.is_some();
        if active {
            assert!(codec.used_cuda());
            sys::FAIL.set(true);
        }
        wires[1][MIN_RX_BYTES / 2] ^= 1;
        assert_eq!(codec.decode_batch(&wires), Err("invalid payload CRC-16"));
        assert!(!sys::FAIL.get());
        assert!(!codec.used_cuda());
        assert!(codec.device.is_none());
        wires[1][MIN_RX_BYTES / 2] ^= 1;
        assert_eq!(codec.decode_batch(&wires).unwrap().len(), 2);
        assert!(!codec.used_cuda());
    }

    // Check that receive rejects corruption before returning any bundle.
    #[test]
    fn receive_rejects_corruption_before_returning_any_bundle() {
        let payload = vec![0xac; MIN_RX_BYTES + 17];
        let mut codec = X25Batch::automatic();
        let available = codec.device.is_some();
        let mut wires: Vec<_> = (0..3)
            .map(|i| sample(&payload, i).encode_with_block_crcs())
            .collect();
        let len = wires[1].len();
        // First, middle and final payload bytes, then both CRC bytes.
        for i in [len - 4 - payload.len(), len / 2, len - 5, len - 3, len - 2] {
            wires[1][i] ^= 1;
            assert_eq!(codec.decode(&wires[1]), Err("invalid payload CRC-16"));
            assert_eq!(codec.used_cuda(), available);
            assert_eq!(codec.decode_batch(&wires), Err("invalid payload CRC-16"));
            assert_eq!(codec.used_cuda(), available);
            wires[1][i] ^= 1;
        }
        let wire = &wires[1];
        for end in [0, 1, 6, len / 2, len - 4, len - 3, len - 2, len - 1] {
            assert_eq!(codec.decode(&wire[..end]), Bundle::decode(&wire[..end]));
            assert!(codec.decode(&wire[..end]).is_err());
        }
        for i in [0, 2, 5, len - 4, len - 1] {
            let mut bad = wire.clone();
            bad[i] ^= 1;
            assert_eq!(codec.decode(&bad), Bundle::decode(&bad));
            assert!(codec.decode(&bad).is_err());
        }
        let mut extra = wire.clone();
        extra.push(0);
        assert_eq!(
            codec.decode(&extra),
            Err("invalid bundle terminator or trailing bytes")
        );
        assert_eq!(codec.decode_batch(&wires).unwrap().len(), 3);
    }

    // Check that receive fallback preserves CPU checks and resets backend flag.
    #[test]
    fn receive_fallback_preserves_cpu_checks_and_resets_backend_flag() {
        let data = vec![0x55; MIN_RX_BYTES];
        let large = sample(&data, 1);
        let mut codec = X25Batch::automatic();
        let good = large.encode_with_block_crcs();
        assert_eq!(codec.decode(&good).unwrap(), large);
        for other in [
            large.encode_with_crc32c(),
            large.encode_with_primary_crc(),
            sample(b"short", 2).encode_with_block_crcs(),
        ] {
            assert_eq!(codec.decode(&other), Bundle::decode(&other));
            assert!(!codec.used_cuda());
        }
        let mut mixed = [good.clone(), large.encode_with_crc32c()];
        assert_eq!(codec.decode_batch(&mixed).unwrap().len(), 2);
        assert!(!codec.used_cuda());
        let index = mixed[1].len() - 2;
        mixed[1][index] ^= 1;
        assert_eq!(codec.decode_batch(&mixed), Err("invalid block CRC-32C"));
        assert!(!codec.used_cuda());
        assert!(codec.decode_batch(&[]).unwrap().is_empty());
        codec.device = None;
        let mut bad = good.clone();
        bad[500] ^= 1;
        assert_eq!(codec.decode(&good).unwrap(), large);
        assert_eq!(codec.decode(&bad), Err("invalid payload CRC-16"));
        assert_eq!(
            codec.decode_batch(&[bad, good]),
            Err("invalid payload CRC-16")
        );
        assert!(!codec.used_cuda());
    }
}
