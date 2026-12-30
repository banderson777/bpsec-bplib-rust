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
pub const STREAM_MIN: usize = 1024 * 1024;
const TILE: u32 = 16 * 128;

// Describe an output region for one device operation.
pub struct Target<'a> {
    pub iv: [u8; 12],
    pub aad: &'a [u8],
    pub data: &'a [u8],
}

// Own the accelerator resources shared by a batch of requests.
pub struct Engine {
    targets: u64,
    lanes: Vec<Lane>,
    kernel: CudaFunction,
    splits: u64,
    launches: u64,
    failed: bool,
}

impl Engine {
    /// Use only with a trusted system CUDA driver, GPU and driver search path.
    pub fn new(ordinal: usize) -> Result<Self> {
        Self::with_streams(ordinal, 1)
    }

    // Allocate an engine with the caller's selected stream count.
    pub fn with_streams(ordinal: usize, streams: usize) -> Result<Self> {
        if !(1..=2).contains(&streams) {
            return Err("expected one or two CUDA streams");
        }
        // SAFETY: loading the administrator-provided CUDA driver only.
        if !unsafe { sys::is_culib_present() } {
            return Err("CUDA driver unavailable");
        }
        Self::initialize(ordinal, streams).map_err(|_| "CUDA GCM initialization failed")
    }

    // Set up the device state before submitting the first job.
    fn initialize(ordinal: usize, streams: usize) -> std::result::Result<Self, DriverError> {
        let context = CudaContext::new(ordinal)?;
        // SAFETY: this cudarc wrapper is private to Engine. Each device
        // slice is allocated, used and freed on its owning lane's stream.
        // No slice or view escapes or crosses streams. The lane's explicit
        // completion event covers the download and wipe before reuse.
        unsafe { context.disable_event_tracking() };

        let module = context.load_module(Ptx::from_src(include_str!(concat!(
            env!("OUT_DIR"),
            "/gctr.ptx"
        ))))?;
        let lanes = (0..streams)
            .map(|_| Lane::new(&context))
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self {
            kernel: module.load_function("gctr")?,
            targets: 0,
            lanes,
            splits: 0,
            launches: 0,
            failed: false,
        })
    }

    // Determine the launches required for this batch.
    pub fn launches(&self) -> u64 {
        self.launches
    }

    // Divide work into ranges that fit the available device lanes.
    pub fn splits(&self) -> u64 {
        self.splits
    }

    // Associate each batch result with its destination.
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

    // Authenticate the input records and return plaintext only on successful verification.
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

    // Check the batch shape and bounds before submitting work.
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

    // Process the requested inputs with the chosen device operation.
    fn transform(
        &mut self,
        key: &[u8; 32],
        targets: &[Target<'_>],
        total: usize,
    ) -> Result<Vec<Vec<u8>>> {
        if total == 0 {
            return Ok(vec![Vec::new(); targets.len()]);
        }
        let cut = if self.lanes.len() == 2 && total >= STREAM_MIN {
            split_at_block(targets, total)
        } else {
            total
        };
        let active = if cut < total { 2 } else { 1 };
        let ranges = [0..cut, cut..total];
        let lanes = &mut self.lanes[..active];
        // Finish every allocation before exposing key material or queuing DMA.
        for (lane, range) in lanes.iter_mut().zip(&ranges) {
            let used = PARAM_BYTES + range.len();
            if used > lane.buffer.len() {
                (lane.host, lane.buffer) = allocate(&lane.stream, used)
                    .map_err(|_| "CUDA GCM staging allocation failed")?;
            }
        }
        let mut schedule = zeroize::Zeroizing::new([0; KEY_BYTES]);
        expand_key(key, &mut schedule[..]);
        let mut work = Vec::with_capacity(active);
        for (lane, range) in lanes.iter_mut().zip(ranges) {
            work.push(lane.pack(&schedule, targets, range)?);
        }

        // Enqueue independent streams before any host wait. In each stream
        // upload -> GCTR -> download -> wipe is ordered by CUDA.
        let result = work
            .iter_mut()
            .try_for_each(|w| w.start(&self.kernel))
            .and_then(|()| work.iter_mut().try_for_each(Work::download));
        let mut failed = result.is_err();
        for w in &mut work {
            failed |= w.wipe().is_err();
        }
        for w in &work {
            failed |= w.done.record(w.stream).is_err();
        }
        if !failed {
            for w in &mut work {
                failed |= w.join().is_err();
            }
        }
        if failed {
            self.failed = true;
            return Err("CUDA GCM operation failed");
        }
        self.launches += active as u64;
        self.splits += (active - 1) as u64;
        self.targets += targets.iter().filter(|t| !t.data.is_empty()).count() as u64;

        // Reassemble the original target sequence before tag generation or
        // publication. Only a target spanning the cut needs two copies.
        Ok(split_outputs(targets, &work, cut))
    }
}

/// Round down relative to the target's own counter origin, even if
/// preceding targets have partial final blocks or are empty.
fn split_at_block(targets: &[Target<'_>], total: usize) -> usize {
    let mid = total / 2;
    let mut start = 0;
    for t in targets {
        if start + t.data.len() > mid {
            return start + (mid - start) / 16 * 16;
        }
        start += t.data.len();
    }
    unreachable!("validated nonempty batch")
}

// Keep a stream and its staging buffers together while work is outstanding.
struct Lane {
    done: cudarc::driver::CudaEvent,
    stream: Arc<CudaStream>,
    host: PinnedHostSlice<u8>,
    buffer: CudaSlice<u8>,
    #[cfg(test)]
    events: Vec<cudarc::driver::CudaEvent>,
}

impl Lane {
    // Initialize device resources for the selected workload.
    fn new(context: &Arc<CudaContext>) -> std::result::Result<Self, DriverError> {
        let stream = context.new_stream()?;
        let (host, buffer) = allocate(&stream, PARAM_BYTES + 8192)?;
        Ok(Self {
            // Scoped to this lane. Do not change scheduling flags on
            // the primary CUDA context shared with other clients.
            done: context.new_event(None)?,
            stream,
            host,
            buffer,
            #[cfg(test)]
            events: Vec::new(),
        })
    }

    // Lay out inputs in the staging buffer for a device submission.
    fn pack<'a>(
        &'a mut self,
        schedule: &[u8; KEY_BYTES],
        targets: &[Target<'_>],
        range: std::ops::Range<usize>,
    ) -> Result<Work<'a>> {
        let memory = self
            .host
            .as_mut_slice()
            .map_err(|_| "CUDA GCM host staging failed")?;
        let mut work = Work {
            done: &self.done,
            stream: &self.stream,
            buffer: &mut self.buffer,
            bytes: &mut memory[..PARAM_BYTES + range.len()],
            tiles: 0,
            count: 0,
            first_block: 0,
            pending: false,
            #[cfg(test)]
            events: &self.events,
        };
        let (params, input) = work.bytes.split_at_mut(PARAM_BYTES);
        params[..KEY_BYTES].copy_from_slice(schedule);
        let mut pos = 0;
        for t in targets {
            let start = pos;
            pos += t.data.len();
            let lo = start.max(range.start);
            let hi = pos.min(range.end);
            if lo >= hi {
                continue;
            }
            if work.count == 0 {
                debug_assert_eq!((lo - start) % 16, 0);
                work.first_block = ((lo - start) / 16) as u32;
            }
            let offset = lo - range.start;
            let length = hi - lo;
            let base = KEY_BYTES + work.count as usize * DESC_BYTES;
            let desc = &mut params[base..base + DESC_BYTES];
            desc[..12].copy_from_slice(&t.iv);
            desc[12..16].copy_from_slice(&(offset as u32).to_le_bytes());
            desc[16..20].copy_from_slice(&(length as u32).to_le_bytes());
            desc[20..].copy_from_slice(&work.tiles.to_le_bytes());
            input[offset..offset + length].copy_from_slice(&t.data[lo - start..hi - start]);
            work.tiles += (length as u32).div_ceil(TILE);
            work.count += 1;
        }
        Ok(work)
    }
}

/// Exclusive borrow of one lane until DMA has finished and staging is wiped.
struct Work<'a> {
    done: &'a cudarc::driver::CudaEvent,
    stream: &'a Arc<CudaStream>,
    buffer: &'a mut CudaSlice<u8>,
    bytes: &'a mut [u8],
    tiles: u32,
    count: u32,
    first_block: u32,
    pending: bool,
    #[cfg(test)]
    events: &'a [cudarc::driver::CudaEvent],
}

impl Work<'_> {
    // Record the current timing sample for later comparison.
    #[cfg(test)]
    fn stamp(&self, i: usize) -> std::result::Result<(), DriverError> {
        if let Some(event) = self.events.get(i) {
            event.record(self.stream)?;
        }
        Ok(())
    }

    // Obtain the bytes needed by the current operation.
    fn data(&self) -> &[u8] {
        debug_assert!(!self.pending);
        &self.bytes[PARAM_BYTES..]
    }

    // Start the configured operation after initialization.
    fn start(&mut self, kernel: &CudaFunction) -> std::result::Result<(), DriverError> {
        self.pending = true;
        #[cfg(test)]
        self.stamp(0)?;
        self.stream.memcpy_htod(&*self.bytes, self.buffer)?;
        #[cfg(test)]
        self.stamp(1)?;
        let config = LaunchConfig {
            grid_dim: (self.tiles, 1, 1),
            block_dim: (128, 1, 1),
            shared_mem_bytes: 0,
        };
        // SAFETY: each lane has a separate allocation, a 60-word key and
        // 1..=32 descriptors with lane-local offsets and clipped block ranges.
        // Only the first descriptor can continue a previous target. The
        // 32 MiB limit bounds both counter and offset arithmetic. Work holds
        // the buffers exclusively through synchronization on every path.
        unsafe {
            self.stream
                .launch_builder(kernel)
                .arg(&mut *self.buffer)
                .arg(&self.count)
                .arg(&self.first_block)
                .launch(config)?;
        }
        #[cfg(test)]
        self.stamp(2)?;
        Ok(())
    }

    // Transfer completed output from device storage.
    fn download(&mut self) -> std::result::Result<(), DriverError> {
        #[cfg(test)]
        self.stamp(3)?;
        self.stream.memcpy_dtoh(
            &self.buffer.slice(PARAM_BYTES..self.bytes.len()),
            &mut self.bytes[PARAM_BYTES..],
        )?;
        #[cfg(test)]
        self.stamp(4)?;
        Ok(())
    }

    // Clear sensitive workspace contents before reuse or release.
    fn wipe(&mut self) -> std::result::Result<(), DriverError> {
        // A wipe can be queued even on a lane skipped after a submit error.
        self.pending = true;
        self.stream
            .memset_zeros(&mut self.buffer.slice_mut(..self.bytes.len()))
    }

    // Wait for submitted work before consuming its results.
    fn join(&mut self) -> std::result::Result<(), DriverError> {
        wait_for_completion(self.done)?;
        self.pending = false;
        Ok(())
    }
}

/// On WSL even a blocking event can spin in the driver when CUDA
/// falls behind. Never switch to a synchronous wait on an unready
/// event after a fixed poll count. Limit wakeups during a long delay.
fn wait_for_completion(event: &cudarc::driver::CudaEvent) -> std::result::Result<(), DriverError> {
    wait_until_ready(
        || event.try_is_complete(),
        |micros| std::thread::sleep(std::time::Duration::from_micros(micros)),
    )?;
    // Check the final driver status before reading or clearing staging.
    event.synchronize()
}

// Wait for the outstanding device operation before reusing its buffers.
fn wait_until_ready<E>(
    mut query: impl FnMut() -> std::result::Result<bool, E>,
    mut sleep: impl FnMut(u64),
) -> std::result::Result<(), E> {
    // Most small launches finish within a few wakeups. Exponential
    // backoff from the first miss penalizes every record at cap one.
    let mut short = 8;
    let mut delay = 25;
    while !query()? {
        sleep(delay);
        if short > 1 {
            short -= 1;
        } else {
            delay = (delay * 2).min(1000);
        }
    }
    Ok(())
}

impl Drop for Work<'_> {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        if self.pending {
            let _ = self.wipe();
            // Do not rely on the event that may have just failed.
            let _ = self.stream.synchronize();
        }
        self.bytes.zeroize();
    }
}

/// One cacheable page-locked workspace per stream. Write-combining would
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

// Separate packed device output into the original request boundaries.
fn split_outputs(targets: &[Target<'_>], work: &[Work<'_>], cut: usize) -> Vec<Vec<u8>> {
    let mut pos = 0;
    let mut outputs = Vec::with_capacity(targets.len());
    for t in targets {
        let end = pos + t.data.len();
        let mut output = Vec::with_capacity(t.data.len());
        if pos < cut {
            output.extend_from_slice(&work[0].data()[pos..end.min(cut)]);
        }
        if end > cut {
            output.extend_from_slice(&work[1].data()[pos.saturating_sub(cut)..end - cut]);
        }
        outputs.push(output);
        pos = end;
    }
    outputs
}

#[cfg(test)]
mod tests {
    use super::*;

    // Require sleeping waits for slow events and propagation of completion errors.
    #[test]
    fn completion_keeps_sleeping_through_slow_events_and_propagates_errors() {
        for outcome in [Ok(true), Err("driver error")] {
            let mut queries = std::iter::repeat_n(Ok(false), 100).chain([outcome]);
            let mut sleeps = Vec::new();
            let result = wait_until_ready(|| queries.next().unwrap(), |us| sleeps.push(us));
            assert_eq!(result, outcome.map(|_| ()));
            assert_eq!(sleeps.len(), 100);
            assert_eq!(&sleeps[..8], &[25; 8]);
            assert_eq!(&sleeps[8..13], &[50, 100, 200, 400, 800]);
            assert!(sleeps[13..].iter().all(|&us| us == 1000));
        }
        wait_until_ready(|| Ok::<_, ()>(true), |_| panic!("already complete")).unwrap();
    }

    // Compare the expanded schedule with the AES-256 example.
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

    // Check that no stale data survives cleanup.
    fn assert_clean(engine: &Engine) {
        for engine in &engine.lanes {
            assert!(engine.host.as_slice().unwrap().iter().all(|&v| v == 0));
            let data = engine.stream.clone_dtoh(&engine.buffer).unwrap();
            engine.stream.synchronize().unwrap();
            assert!(data.iter().all(|&v| v == 0));
        }
    }

    // Submit a short batch after a full batch and verify both workspaces are cleared.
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
        assert_eq!(engine.lanes[0].host.len(), MAX + PARAM_BYTES);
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
        let before = engine.lanes[0].host.as_ptr().unwrap();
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
        assert_eq!(engine.lanes[0].host.as_ptr().unwrap(), before);
        assert_eq!(engine.launches(), 3);
        assert_eq!(engine.targets(), 65);
        assert_clean(&engine);
    }

    // Compare split targets with a single stream and check staging buffers after cleanup.
    #[test]
    #[ignore = "requires a trusted CUDA device"]
    fn split_targets_match_single_stream_and_clear_staging() {
        let mut one = Engine::new(0).unwrap();
        let mut two = Engine::with_streams(0, 2).unwrap();
        let key = [19; 32];
        for (i, lengths) in [
            vec![0, 0],
            vec![STREAM_MIN - 1],
            vec![STREAM_MIN],
            vec![13, 0, STREAM_MIN + 33, 19, 0],
            vec![STREAM_MIN / 2, 0, STREAM_MIN / 2],
            vec![MAX / MAX_TARGETS; MAX_TARGETS],
            vec![17],
        ]
        .into_iter()
        .enumerate()
        {
            let data: Vec<_> = lengths
                .iter()
                .enumerate()
                .map(|(k, n)| vec![k as u8; *n])
                .collect();
            let targets: Vec<_> = data
                .iter()
                .enumerate()
                .map(|(k, bytes)| Target {
                    iv: [(i * 32 + k) as u8; 12],
                    aad: b"stream",
                    data: bytes,
                })
                .collect();
            let before = two.launches();
            let sealed = two.seal_batch(&key, &targets).unwrap();
            assert!(sealed == one.seal_batch(&key, &targets).unwrap());
            let len: usize = lengths.iter().sum();
            let launches = u64::from(len != 0) + u64::from(len >= STREAM_MIN);
            assert_eq!(two.launches() - before, launches);
            assert_clean(&two);
            let encrypted: Vec<_> = targets
                .iter()
                .zip(&sealed)
                .map(|(t, (ct, _))| Target {
                    iv: t.iv,
                    aad: t.aad,
                    data: ct,
                })
                .collect();
            let mut tags: Vec<_> = sealed.iter().map(|(_, t)| *t).collect();
            tags.last_mut().unwrap()[0] ^= 1;
            assert!(two.open_batch(&key, &encrypted, &tags).is_err());
            assert_eq!(two.launches() - before, launches);
            tags.last_mut().unwrap()[0] ^= 1;
            assert!(two.open_batch(&key, &encrypted, &tags).unwrap() == data);
            assert_eq!(two.launches() - before, 2 * launches);
            assert_eq!(two.targets(), one.targets() * 2);
            assert_clean(&two);
        }
        assert_eq!(two.splits(), 8);
    }

    /// CUDA event intervals relative to a common stream dependency. Diagnostic
    /// only. Do not use this test to measure uninstrumented wall throughput.
    #[test]
    #[ignore = "requires a trusted CUDA device"]
    fn profile_stream_overlap() {
        use sys::CUevent_flags::CU_EVENT_DEFAULT;
        let mut engine = Engine::with_streams(0, 2).unwrap();
        for lane in &mut engine.lanes {
            lane.events = (0..5)
                .map(|_| {
                    lane.stream
                        .context()
                        .new_event(Some(CU_EVENT_DEFAULT))
                        .unwrap()
                })
                .collect();
        }
        let mut iv = 0u32;
        for kib in [1024, 2048, 4096, 16384] {
            let bytes = vec![42u8; kib * 1024];
            for trial in 0..=32 {
                iv += 1;
                let mut nonce = [0; 12];
                nonce[..4].copy_from_slice(&iv.to_be_bytes());
                let target = Target {
                    iv: nonce,
                    aad: b"timing",
                    data: &bytes,
                };
                let origin = engine.lanes[0]
                    .stream
                    .record_event(Some(CU_EVENT_DEFAULT))
                    .unwrap();
                engine.lanes[1].stream.wait(&origin).unwrap();
                engine.seal_batch(&[3; 32], &[target]).unwrap();
                if trial == 0 {
                    continue;
                }
                let mut times = Vec::new();
                for lane in &engine.lanes {
                    for event in &lane.events {
                        times.push(format!("{:.3}", origin.elapsed_ms(event).unwrap() * 1000.0));
                    }
                }
                println!("STREAM,{kib},{trial},{}", times.join(","));
            }
        }
    }
}
