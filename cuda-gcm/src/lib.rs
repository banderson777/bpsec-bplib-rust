//! Private experimental AES-256-GCM backend. Only GCTR runs on CUDA.
//! The CPU authenticates AAD and ciphertext before any receive-side launch.
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes256,
};
use cudarc::{
    driver::{
        sys, CudaContext, CudaFunction, CudaSlice, CudaStream, DriverError, LaunchConfig,
        PushKernelArg,
    },
    nvrtc::Ptx,
};
use ghash::{universal_hash::UniversalHash, GHash};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, &'static str>;
const MAX: usize = 32 * 1024 * 1024;

pub const MAX_TARGETS: usize = 32;
const DESC_BYTES: usize = 24;
const PARAM_BYTES: usize = 32 + MAX_TARGETS * DESC_BYTES;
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
    params: CudaSlice<u8>,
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
        Ok(Self {
            kernel: module.load_function("gctr")?,
            targets: 0,
            params: stream.alloc_zeros(PARAM_BYTES)?,
            buffer: stream.alloc_zeros(8192)?,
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
        let mut params = Zeroizing::new([0u8; PARAM_BYTES]);
        params[..32].copy_from_slice(key);
        let mut input = Zeroizing::new(Vec::with_capacity(total));
        let mut tiles = 0u32;
        let mut count = 0u32;
        for t in targets.iter().filter(|t| !t.data.is_empty()) {
            let start = 32 + count as usize * DESC_BYTES;
            let desc = &mut params[start..start + DESC_BYTES];
            desc[..12].copy_from_slice(&t.iv);
            desc[12..16].copy_from_slice(&(input.len() as u32).to_le_bytes());
            desc[16..20].copy_from_slice(&(t.data.len() as u32).to_le_bytes());
            desc[20..].copy_from_slice(&tiles.to_le_bytes());
            input.extend_from_slice(t.data);
            tiles += (t.data.len() as u32).div_ceil(TILE);
            count += 1;
        }
        let mut output = Zeroizing::new(vec![0u8; total]);
        let result = self.run(
            &params[..32 + count as usize * DESC_BYTES],
            &input,
            &mut output,
            tiles,
            count,
        );
        // Attempt every cleanup even after a failed transfer or kernel. Never
        // return output on an error. Retire the context for this handle.
        let wipe_key = self.stream.memset_zeros(&mut self.params);
        let wipe_data = self.stream.memset_zeros(&mut self.buffer);
        let sync = self.stream.synchronize();
        if result.and(wipe_key).and(wipe_data).and(sync).is_err() {
            self.failed = true;
            return Err("CUDA GCM operation failed");
        }
        self.launches += 1;
        self.targets += u64::from(count);
        let mut rest = output.as_slice();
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
        &mut self,
        params: &[u8],
        input: &[u8],
        output: &mut [u8],
        tiles: u32,
        count: u32,
    ) -> std::result::Result<(), DriverError> {
        if self.buffer.len() < input.len() {
            self.buffer = self.stream.alloc_zeros(input.len())?;
        }
        self.stream.memcpy_htod(params, &mut self.params)?;
        self.stream.memcpy_htod(input, &mut self.buffer)?;

        let config = LaunchConfig {
            grid_dim: (tiles, 1, 1),
            block_dim: (128, 1, 1),
            shared_mem_bytes: 0,
        };
        // SAFETY: count is 1..=32. Every tile selects a populated descriptor
        // whose offset and length were computed from the same packed input.
        // The 32 MiB cap bounds all 32-bit offsets. Target-local 16-byte
        // ranges are disjoint and clipped at the descriptor length. The launch has at least 60 threads per
        // block for key cleanup. All copies and cleanup share one stream.
        unsafe {
            self.stream
                .launch_builder(&self.kernel)
                .arg(&self.params)
                .arg(&mut self.buffer)
                .arg(&count)
                .launch(config)?;
        }
        self.stream
            .memcpy_dtoh(&self.buffer.slice(..input.len()), output)
    }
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
