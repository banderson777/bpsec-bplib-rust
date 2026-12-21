//! Private experimental AES-256-GCM backend. Only GCTR runs on CUDA.
//! The CPU authenticates AAD and ciphertext before any receive-side launch.
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes256,
};
use cudarc::{
    driver::{
        sys, CudaContext, CudaFunction, CudaSlice, CudaStream, DriverError, LaunchConfig,
        PinnedHostSlice, PushKernelArg,
    },
    nvrtc::Ptx,
};
use ghash::{universal_hash::UniversalHash, GHash};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type Result<T> = std::result::Result<T, &'static str>;
const MAX: usize = 32 * 1024 * 1024;

pub const MAX_TARGETS: usize = 32;
const DESC_BYTES: usize = 24;
const KEY_BYTES: usize = 60 * 4;
const PARAM_BYTES: usize = KEY_BYTES + MAX_TARGETS * DESC_BYTES;
const TILE: u32 = 16 * 128;

pub struct Target<'a> {
    pub iv: [u8; 12],
    pub aad: &'a [u8],
    pub data: &'a [u8],
}

pub struct Engine {
    targets: u64,
    stream: Arc<CudaStream>,
    kernel: CudaFunction,
    host: PinnedHostSlice<u8>,
    buffer: CudaSlice<u8>,
    launches: u64,
    failed: bool,
}

impl Engine {
    /// Use only with a trusted system CUDA driver, GPU and driver search path.
    pub fn new(ordinal: usize) -> Result<Self> {
        // SAFETY: loading the administrator-provided CUDA driver only.
        if !unsafe { sys::is_culib_present() } {
            return Err("CUDA driver unavailable");
        }
        Self::initialize(ordinal).map_err(|_| "CUDA GCM initialization failed")
    }

    fn initialize(ordinal: usize) -> std::result::Result<Self, DriverError> {
        let context = CudaContext::new(ordinal)?;
        let stream = context.new_stream()?;
        let module = context.load_module(Ptx::from_src(include_str!(concat!(
            env!("OUT_DIR"),
            "/gctr.ptx"
        ))))?;
        let (host, buffer) = allocate(&stream, PARAM_BYTES + 8192)?;
        Ok(Self {
            kernel: module.load_function("gctr")?,
            targets: 0,
            host,
            buffer,
            stream,
            launches: 0,
            failed: false,
        })
    }

    pub fn launches(&self) -> u64 {
        self.launches
    }

    pub fn targets(&self) -> u64 {
        self.targets
    }

    /// The caller supplies fresh IVs. Repeated IVs within a group fail
    /// before upload. Plaintext never leaves the provider on a failed open.
    pub fn seal_batch(
        &mut self,
        key: &[u8; 32],
        targets: &[Target<'_>],
    ) -> Result<Vec<(Vec<u8>, [u8; 16])>> {
        let total = self.validate(targets)?;
        let outputs = self.transform(key, targets, total)?;
        Ok(outputs
            .into_iter()
            .zip(targets)
            .map(|(ct, t)| {
                let tag = authenticate(key, &t.iv, t.aad, &ct);
                (ct, tag)
            })
            .collect())
    }

    pub fn open_batch(
        &mut self,
        key: &[u8; 32],
        targets: &[Target<'_>],
        tags: &[[u8; 16]],
    ) -> Result<Vec<Vec<u8>>> {
        let total = self.validate(targets)?;
        if targets.len() != tags.len() {
            return Err("wrong GCM tag count");
        }
        let mut valid = subtle::Choice::from(1);
        for (t, tag) in targets.iter().zip(tags) {
            valid &= authenticate(key, &t.iv, t.aad, t.data).ct_eq(tag);
        }
        if !bool::from(valid) {
            return Err("GCM verification failed");
        }
        self.transform(key, targets, total)
    }

    fn validate(&self, targets: &[Target<'_>]) -> Result<usize> {
        if self.failed {
            return Err("CUDA GCM engine unavailable");
        }
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err("invalid GCM target count");
        }
        let (mut total, mut aad) = (0, 0);
        for (i, t) in targets.iter().enumerate() {
            if t.data.len() > MAX - total || t.aad.len() > MAX - aad {
                return Err("CUDA GCM input too large");
            }
            if targets[..i].iter().any(|prev| prev.iv == t.iv) {
                return Err("repeated GCM IV");
            }
            total += t.data.len();
            aad += t.aad.len();
        }
        Ok(total)
    }

    fn transform(
        &mut self,
        key: &[u8; 32],
        targets: &[Target<'_>],
        total: usize,
    ) -> Result<Vec<Vec<u8>>> {
        if total == 0 {
            return Ok(vec![Vec::new(); targets.len()]);
        }
        let used = PARAM_BYTES + total;
        if used > self.buffer.len() {
            let (host, buffer) =
                allocate(&self.stream, used).map_err(|_| "CUDA GCM staging allocation failed")?;
            self.host = host;
            self.buffer = buffer;
        }
        let memory = self
            .host
            .as_mut_slice()
            .map_err(|_| "CUDA GCM host staging failed")?;
        let batch = Staging(&mut memory[..used]);
        let (params, input) = batch.0.split_at_mut(PARAM_BYTES);
        expand_key(key, &mut params[..KEY_BYTES]);
        let (mut tiles, mut count, mut offset) = (0u32, 0u32, 0usize);
        for t in targets.iter().filter(|t| !t.data.is_empty()) {
            let start = KEY_BYTES + count as usize * DESC_BYTES;
            let desc = &mut params[start..start + DESC_BYTES];
            desc[..12].copy_from_slice(&t.iv);
            desc[12..16].copy_from_slice(&(offset as u32).to_le_bytes());
            desc[16..20].copy_from_slice(&(t.data.len() as u32).to_le_bytes());
            desc[20..].copy_from_slice(&tiles.to_le_bytes());
            input[offset..offset + t.data.len()].copy_from_slice(t.data);
            offset += t.data.len();
            tiles += (t.data.len() as u32).div_ceil(TILE);
            count += 1;
        }
        let result = Self::run(
            &self.stream,
            &self.kernel,
            &mut self.buffer,
            batch.0,
            tiles,
            count,
        );
        // Every upload, transform, download and wipe uses this stream. Wipe
        // the entire active prefix, even if a previous submission failed.
        let wipe = self.stream.memset_zeros(&mut self.buffer.slice_mut(..used));
        let sync = self.stream.synchronize();
        if result.and(wipe).and(sync).is_err() {
            self.failed = true;
            return Err("CUDA GCM operation failed");
        }
        self.launches += 1;
        self.targets += u64::from(count);
        let mut rest = &batch.0[PARAM_BYTES..];
        Ok(targets
            .iter()
            .map(|t| {
                let (data, tail) = rest.split_at(t.data.len());
                rest = tail;
                data.to_vec()
            })
            .collect())
    }

    fn run(
        stream: &Arc<CudaStream>,
        kernel: &CudaFunction,
        buffer: &mut CudaSlice<u8>,
        batch: &mut [u8],
        tiles: u32,
        count: u32,
    ) -> std::result::Result<(), DriverError> {
        stream.memcpy_htod(&*batch, buffer)?;
        let config = LaunchConfig {
            grid_dim: (tiles, 1, 1),
            block_dim: (128, 1, 1),
            shared_mem_bytes: 0,
        };
        // SAFETY: the fixed header contains 60 little-endian round key
        // words followed by up to 32 packed descriptors. Offsets refer to
        // the data following that header. Each populated descriptor maps
        // disjoint clipped 16-byte blocks. All offsets fit in u32. The caller
        // keeps both buffers alive and synchronizes before any host access.
        unsafe {
            stream
                .launch_builder(kernel)
                .arg(&mut *buffer)
                .arg(&count)
                .launch(config)?;
        }
        stream.memcpy_dtoh(
            &buffer.slice(PARAM_BYTES..batch.len()),
            &mut batch[PARAM_BYTES..],
        )?;
        Ok(())
    }
}

/// One cacheable page-locked workspace per handle. Write-combining would
/// penalize CPU reads when splitting the returned targets.
fn allocate(
    stream: &Arc<CudaStream>,
    len: usize,
) -> std::result::Result<(PinnedHostSlice<u8>, CudaSlice<u8>), DriverError> {
    // SAFETY: initialize all bytes before creating a slice or issuing a copy.
    let mut host = unsafe { stream.context().alloc_pinned_with_flags::<u8>(len, 0)? };
    let ptr = host.as_mut_ptr()?;
    // SAFETY: the fresh allocation has len writable bytes and no outstanding work.
    unsafe { ptr.write_bytes(0, len) };
    Ok((host, stream.alloc_zeros(len)?))
}

struct Staging<'a>(&'a mut [u8]);

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Expand the AES-256 schedule once per batch into the wiped staging area.
/// Replicating a column makes ShiftRows a no-op. A zero-key AES round
/// followed by InvMixColumns thus gives SubWord without lookup tables.
fn expand_key(key: &[u8; 32], schedule: &mut [u8]) {
    schedule[..32].copy_from_slice(key);
    let mut word = aes::Block::default();
    for i in 8..60 {
        let pos = 4 * i;
        word[..4].copy_from_slice(&schedule[pos - 4..pos]);
        if i % 4 == 0 {
            for column in word.chunks_exact_mut(4).skip(1) {
                column.copy_from_slice(&schedule[pos - 4..pos]);
            }
            aes::hazmat::cipher_round(&mut word, &aes::Block::default());
            aes::hazmat::inv_mix_columns(&mut word);
            if i % 8 == 0 {
                word[..4].rotate_left(1);
                word[0] ^= 1 << (i / 8 - 1);
            }
        }
        for j in 0..4 {
            schedule[pos + j] = schedule[pos + j - 32] ^ word[j];
        }
    }
    word.as_mut_slice().zeroize();
}

// SP 800-38D: J0 = IV || 1 for 96-bit IVs. GHASH pads the two fields
// independently and incorporates their original big-endian bit lengths.
fn authenticate(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let aes = Aes256::new(key.into());
    let mut h = aes::Block::default();
    aes.encrypt_block(&mut h);
    let mut hash = GHash::new(&h);
    h.as_mut_slice().zeroize();
    hash.update_padded(aad);
    hash.update_padded(ct);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(8 * aad.len() as u64).to_be_bytes());
    lengths[8..].copy_from_slice(&(8 * ct.len() as u64).to_be_bytes());
    hash.update(&[lengths.into()]);
    let mut mask = aes::Block::default();
    mask[..12].copy_from_slice(iv);
    mask[15] = 1;
    aes.encrypt_block(&mut mask);
    let mut tag: [u8; 16] = hash.finalize().into();
    for (out, byte) in tag.iter_mut().zip(mask.iter()) {
        *out ^= byte;
    }
    mask.as_mut_slice().zeroize();
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_schedule_matches_aes256_example() {
        let mut schedule = [0; KEY_BYTES];
        expand_key(&std::array::from_fn(|i| i as u8), &mut schedule);
        assert_eq!(
            &schedule[32..48],
            &[
                0xa5, 0x73, 0xc2, 0x9f, 0xa1, 0x76, 0xc4, 0x98, 0xa9, 0x7f, 0xce, 0x93, 0xa5, 0x72,
                0xc0, 0x9c
            ]
        );
        assert_eq!(
            &schedule[224..],
            &[
                0x24, 0xfc, 0x79, 0xcc, 0xbf, 0x09, 0x79, 0xe9, 0x37, 0x1a, 0xc2, 0x3c, 0x6d, 0x68,
                0xde, 0x36
            ]
        );
    }

    fn assert_clean(engine: &Engine) {
        assert!(engine.host.as_slice().unwrap().iter().all(|&v| v == 0));
        let data = engine.stream.clone_dtoh(&engine.buffer).unwrap();
        engine.stream.synchronize().unwrap();
        assert!(data.iter().all(|&v| v == 0));
    }

    #[test]
    #[ignore = "requires a trusted CUDA device"]
    fn max_batch_then_short_reuse_clears_both_workspaces() {
        let mut engine = Engine::new(0).unwrap();
        let input = vec![0x5a; MAX / MAX_TARGETS];
        let targets: Vec<_> = (0..MAX_TARGETS)
            .map(|i| Target {
                data: &input,
                iv: [i as u8; 12],
                aad: b"full",
            })
            .collect();
        let sealed = engine.seal_batch(&[42; 32], &targets).unwrap();
        assert_eq!(engine.host.len(), MAX + PARAM_BYTES);
        assert_clean(&engine);
        let encrypted: Vec<_> = targets
            .iter()
            .zip(&sealed)
            .map(|(t, (ct, _))| Target {
                data: ct,
                iv: t.iv,
                aad: t.aad,
            })
            .collect();
        let mut tags: Vec<_> = sealed.iter().map(|(_, tag)| *tag).collect();
        tags[MAX_TARGETS - 1][15] ^= 1;
        assert!(engine.open_batch(&[42; 32], &encrypted, &tags).is_err());
        assert_eq!(engine.launches(), 1);
        assert_clean(&engine);
        tags[MAX_TARGETS - 1][15] ^= 1;
        let plain = engine.open_batch(&[42; 32], &encrypted, &tags).unwrap();
        assert!(plain.iter().all(|d| *d == input));
        assert_clean(&engine);
        let before = engine.host.as_ptr().unwrap();
        let small = [Target {
            data: &[0; 17],
            iv: [99; 12],
            aad: &[],
        }];
        let key = [0xa5; 32];
        let result = engine.seal_batch(&key, &small).unwrap();
        let mut counter = aes::Block::default();
        counter[..12].copy_from_slice(&small[0].iv);
        counter[15] = 2;
        Aes256::new(&key.into()).encrypt_block(&mut counter);
        assert_eq!(result[0].0[..16], counter[..]);
        assert_eq!(engine.host.as_ptr().unwrap(), before);
        assert_eq!(engine.launches(), 3);
        assert_eq!(engine.targets(), 65);
        assert_clean(&engine);
    }
}
