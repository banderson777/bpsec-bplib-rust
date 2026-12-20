//! Optional BPv7 CRC-16/X-25 batch encoding on an NVIDIA CUDA device.
//! Only plain payload block bytes enter the device. No security or custody
//! decision, secret key, or protocol parser runs there.
use super::{Bundle, Crc, X25};
use cudarc::{
    driver::{
        sys, CudaContext, CudaFunction, CudaSlice, CudaStream, DriverError, LaunchConfig,
        PushKernelArg,
    },
    nvrtc::Ptx,
};
use std::{io, sync::Arc};

const TILE: usize = 64;
const MIN_BYTES: usize = 256 * 1024;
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

    /// True only if the last batch actually completed a device launch and copy.
    pub fn used_cuda(&self) -> bool {
        self.used_cuda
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
            self.tiles.extend_from_slice(&wire[start..start + complete]);
            starts.push(start);
            wires.push(wire);
        }
        let count = self.tiles.len() / TILE;
        debug_assert!(count > 0);
        if self.input.len() < self.tiles.len() {
            self.input = self.stream.alloc_zeros(self.tiles.len())?;
            self.output = self.stream.alloc_zeros(count)?;
        }
        self.parts.resize(count, 0);
        let mut input = self.input.slice_mut(..self.tiles.len());
        self.stream.memcpy_htod(&self.tiles, &mut input)?;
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
}
