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

pub struct Engine {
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
            params: stream.alloc_zeros(44)?,
            buffer: stream.alloc_zeros(8192)?,
            stream,
            launches: 0,
            failed: false,
        })
    }

    pub fn launches(&self) -> u64 {
        self.launches
    }

    /// The caller supplies a fresh, unique 96-bit IV for each encryption.
    pub fn seal(
        &mut self,
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16])> {
        self.validate(aad, plain)?;
        let ct = self.transform(key, iv, plain)?;
        let tag = authenticate(key, iv, aad, &ct);
        Ok((ct, tag))
    }

    pub fn open(
        &mut self,
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>> {
        self.validate(aad, ct)?;
        if !bool::from(authenticate(key, iv, aad, ct).ct_eq(tag)) {
            return Err("GCM verification failed");
        }
        self.transform(key, iv, ct)
    }

    fn validate(&self, aad: &[u8], input: &[u8]) -> Result<()> {
        if self.failed {
            return Err("CUDA GCM engine unavailable");
        }
        // Also bounds all byte offsets, bit lengths and the 32-bit counter.
        if input.len() > MAX || aad.len() > MAX {
            return Err("CUDA GCM input too large");
        }
        Ok(())
    }

    fn transform(&mut self, key: &[u8; 32], iv: &[u8; 12], input: &[u8]) -> Result<Vec<u8>> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let mut params = Zeroizing::new([0u8; 44]);
        params[..32].copy_from_slice(key);
        params[32..].copy_from_slice(iv);
        let mut output = Zeroizing::new(vec![0u8; input.len()]);
        let result = self.run(&params[..], input, &mut output);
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
        Ok(std::mem::take(&mut *output))
    }

    fn run(
        &mut self,
        params: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), DriverError> {
        if self.buffer.len() < input.len() {
            self.buffer = self.stream.alloc_zeros(input.len())?;
        }
        self.stream.memcpy_htod(params, &mut self.params)?;
        self.stream.memcpy_htod(input, &mut self.buffer)?;
        let size = input.len() as u32;
        let config = LaunchConfig {
            grid_dim: (size.div_ceil(16 * 128), 1, 1),
            block_dim: (128, 1, 1),
            shared_mem_bytes: 0,
        };
        // SAFETY: gctr reads 44 parameter bytes and XORs disjoint 16-byte
        // ranges clipped at size. The launch has at least 60 threads per
        // block for key cleanup. All copies and cleanup share one stream.
        unsafe {
            self.stream
                .launch_builder(&self.kernel)
                .arg(&self.params)
                .arg(&mut self.buffer)
                .arg(&size)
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
