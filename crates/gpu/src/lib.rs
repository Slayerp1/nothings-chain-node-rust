//! GPU nonce search through OpenCL (NVIDIA, AMD, Intel: anything with an OpenCL driver).
//!
//! The kernel is compiled at run time by the driver, so no CUDA/OpenCL SDK is needed to build,
//! and the OpenCL library is loaded dynamically: a machine without a GPU just reports an error
//! and the miner stays on the CPU.
//!
//! Work split: the host hashes the first 64 header bytes once (the "midstate") and hands the
//! kernel the midstate, the next 16 header bytes and the target. Every work item then finishes
//! the double SHA-256 for its own range of nonces and compares the result with the target as a
//! little-endian 256-bit number, exactly like `Searcher::check` in `miner.rs`. The host re-checks
//! every nonce the GPU reports on the CPU before anything is submitted.

//!
//! This crate holds the only `unsafe` code of the miner (the OpenCL calls), so that the chain
//! library can forbid it. It knows nothing about the chain: it takes 84 header bytes and a target.

use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint};
use sha2::{Digest, Sha256};
use std::ptr;

/// Bytes of a block header; the nonce is its last four, little-endian.
pub const HEADER_SIZE: usize = 84;

/// Work items per launch, and nonces each one tries. One launch covers `ITEMS * PER_ITEM`
/// = 2^28 nonces, a divisor of the 2^32 nonce space.
const ITEMS: usize = 1 << 20;
const PER_ITEM: u32 = 256;
pub const BATCH: u64 = ITEMS as u64 * PER_ITEM as u64;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// One SHA-256 compression of a 64-byte block, used here only for the midstate.
fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// A 256-bit little-endian number as eight u32 limbs, most significant first.
fn limbs(le: &[u8; 32]) -> [u32; 8] {
    let mut o = [0u32; 8];
    for (k, limb) in o.iter_mut().enumerate() {
        *limb = u32::from_le_bytes(le[28 - 4 * k..32 - 4 * k].try_into().unwrap());
    }
    o
}

/// Everything the kernel needs for one header, nonce aside.
pub struct Prepared {
    mid: [u32; 8],
    tail: [u32; 4],
    target: [u32; 8],
}

impl Prepared {
    /// `header`: the encoded header (its nonce is ignored). `target`: little-endian 256-bit
    /// number a block hash must not exceed.
    pub fn new(header: &[u8; HEADER_SIZE], target: &[u8; 32]) -> Prepared {
        Self::from_parts(header, limbs(target))
    }

    fn from_parts(enc: &[u8; HEADER_SIZE], target: [u32; 8]) -> Prepared {
        let mut mid = IV;
        compress(&mut mid, &enc[..64]);
        let mut tail = [0u32; 4];
        for (i, w) in tail.iter_mut().enumerate() {
            *w = u32::from_be_bytes(enc[64 + 4 * i..68 + 4 * i].try_into().unwrap());
        }
        Prepared { mid, tail, target }
    }
}

fn kernel_source() -> String {
    let k = K.iter().map(|v| format!("0x{v:08x}u")).collect::<Vec<_>>().join(",");
    let iv = IV.iter().map(|v| format!("0x{v:08x}u")).collect::<Vec<_>>().join(",");
    format!(
        r#"
constant uint K[64] = {{{k}}};
constant uint IV[8] = {{{iv}}};

#define ROTR(x, n) rotate((uint)(x), (uint)(32 - (n)))

inline uint bswap(uint x) {{
    return (x >> 24) | ((x >> 8) & 0x0000ff00u) | ((x << 8) & 0x00ff0000u) | (x << 24);
}}

// State s (8 words) += compression of the 16-word block w.
inline void compress(uint *s, uint *w) {{
    uint a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    #pragma unroll
    for (int i = 0; i < 64; i++) {{
        if (i >= 16) {{
            uint w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            uint s0 = ROTR(w15, 7) ^ ROTR(w15, 18) ^ (w15 >> 3);
            uint s1 = ROTR(w2, 17) ^ ROTR(w2, 19) ^ (w2 >> 10);
            w[i & 15] = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
        }}
        uint S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint ch = (e & f) ^ (~e & g);
        uint t1 = h + S1 + ch + K[i] + w[i & 15];
        uint S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }}
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}}

// out[0] = number of hits, out[1] = the first nonce that met the target.
kernel void search(constant uint *mid, constant uint *tail, constant uint *tgt,
                   uint base, uint per_item, volatile global uint *out) {{
    uint first = base + (uint)get_global_id(0) * per_item;
    for (uint n = 0; n < per_item; n++) {{
        uint nonce = first + n;
        uint st[8], w[16];
        for (int i = 0; i < 8; i++) st[i] = mid[i];
        for (int i = 0; i < 4; i++) w[i] = tail[i];
        w[4] = bswap(nonce);
        w[5] = 0x80000000u;
        for (int i = 6; i < 15; i++) w[i] = 0;
        w[15] = {bits}u;
        compress(st, w);

        for (int i = 0; i < 8; i++) w[i] = st[i];
        w[8] = 0x80000000u;
        for (int i = 9; i < 15; i++) w[i] = 0;
        w[15] = 256u;
        for (int i = 0; i < 8; i++) st[i] = IV[i];
        compress(st, w);

        // The hash is a little-endian number: most significant limb is bswap(st[7]).
        bool hit = true;
        for (int k = 0; k < 8; k++) {{
            uint hv = bswap(st[7 - k]);
            if (hv < tgt[k]) {{ break; }}
            if (hv > tgt[k]) {{ hit = false; break; }}
        }}
        if (hit) {{
            if (atomic_inc(&out[0]) == 0) out[1] = nonce;
        }}
    }}
}}
"#,
        bits = HEADER_SIZE * 8
    )
}

pub struct Gpu {
    pub name: String,
    context: Context,
    queue: CommandQueue,
    kernel: Kernel,
}

impl Gpu {
    /// Pick the best GPU (NVIDIA first), compile the kernel and prove it right against the CPU.
    pub fn new() -> Result<Gpu, String> {
        let ids = get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| format!("no OpenCL GPU found ({e})"))?;
        let mut best: Option<(i32, Device)> = None;
        for id in ids {
            let d = Device::new(id);
            let name = d.name().unwrap_or_default();
            let score = if name.to_lowercase().contains("nvidia") { 1_000_000 } else { 0 } + d.max_compute_units().unwrap_or(0) as i32;
            if best.as_ref().is_none_or(|(s, _)| score > *s) {
                best = Some((score, d));
            }
        }
        let (_, device) = best.ok_or("no OpenCL GPU found")?;
        let name = device.name().unwrap_or_else(|_| "GPU".into());
        let context = Context::from_device(&device).map_err(|e| format!("context: {e}"))?;
        let queue = CommandQueue::create_default(&context, 0).map_err(|e| format!("queue: {e}"))?;
        let program = Program::create_and_build_from_source(&context, &kernel_source(), "").map_err(|log| format!("kernel build failed: {log}"))?;
        let kernel = Kernel::create(&program, "search").map_err(|e| format!("kernel: {e}"))?;
        let gpu = Gpu { name, context, queue, kernel };
        gpu.self_test()?;
        Ok(gpu)
    }

    /// First nonce in `[base, base + BATCH)` that meets the target, if any. `base + BATCH` must
    /// not pass 2^32.
    pub fn search(&self, p: &Prepared, base: u32) -> Result<Option<u32>, String> {
        self.run(p, base, ITEMS, PER_ITEM)
    }

    fn run(&self, p: &Prepared, base: u32, items: usize, per_item: u32) -> Result<Option<u32>, String> {
        fn e(what: &'static str) -> impl Fn(opencl3::error_codes::ClError) -> String {
            move |err| format!("{what}: {err}")
        }
        unsafe {
            let mut mid = Buffer::<cl_uint>::create(&self.context, CL_MEM_READ_ONLY, 8, ptr::null_mut()).map_err(e("buf"))?;
            let mut tail = Buffer::<cl_uint>::create(&self.context, CL_MEM_READ_ONLY, 4, ptr::null_mut()).map_err(e("buf"))?;
            let mut tgt = Buffer::<cl_uint>::create(&self.context, CL_MEM_READ_ONLY, 8, ptr::null_mut()).map_err(e("buf"))?;
            let mut out = Buffer::<cl_uint>::create(&self.context, CL_MEM_READ_WRITE, 2, ptr::null_mut()).map_err(e("buf"))?;
            self.queue.enqueue_write_buffer(&mut mid, CL_BLOCKING, 0, &p.mid, &[]).map_err(e("write"))?;
            self.queue.enqueue_write_buffer(&mut tail, CL_BLOCKING, 0, &p.tail, &[]).map_err(e("write"))?;
            self.queue.enqueue_write_buffer(&mut tgt, CL_BLOCKING, 0, &p.target, &[]).map_err(e("write"))?;
            self.queue.enqueue_write_buffer(&mut out, CL_BLOCKING, 0, &[0u32, 0u32], &[]).map_err(e("write"))?;
            let ev = ExecuteKernel::new(&self.kernel)
                .set_arg(&mid)
                .set_arg(&tail)
                .set_arg(&tgt)
                .set_arg(&base)
                .set_arg(&per_item)
                .set_arg(&out)
                .set_global_work_size(items)
                .enqueue_nd_range(&self.queue)
                .map_err(e("launch"))?;
            ev.wait().map_err(e("wait"))?;
            let mut res = [0u32; 2];
            self.queue.enqueue_read_buffer(&out, CL_BLOCKING, 0, &mut res, &[]).map_err(e("read"))?;
            Ok((res[0] > 0).then_some(res[1]))
        }
    }

    /// Hash a fixed header on the CPU, then ask the GPU for that very nonce with the target set
    /// to the hash (must hit) and to the hash minus one (must miss).
    fn self_test(&self) -> Result<(), String> {
        let mut enc = [0x5au8; HEADER_SIZE];
        let nonce = 0x0123_4567u32;
        enc[HEADER_SIZE - 4..].copy_from_slice(&nonce.to_le_bytes());
        let hash: [u8; 32] = Sha256::digest(Sha256::digest(enc)).into(); // little-endian number
        let mut exact = limbs(&hash);
        let hit = Prepared::from_parts(&enc, exact);
        if self.run(&hit, nonce, 1, 1)? != Some(nonce) {
            return Err("GPU self-test failed: kernel does not reproduce the CPU hash".into());
        }
        // target = hash - 1 (hash is never zero in practice)
        for l in exact.iter_mut().rev() {
            let (v, borrow) = l.overflowing_sub(1);
            *l = v;
            if !borrow {
                break;
            }
        }
        let miss = Prepared::from_parts(&enc, exact);
        if self.run(&miss, nonce, 1, 1)?.is_some() {
            return Err("GPU self-test failed: kernel accepts a hash above the target".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midstate_matches_sha2() {
        // sha256d via our compress on a 84-byte message == sha2, so midstate + tail logic is right.
        let msg: Vec<u8> = (0..HEADER_SIZE as u8).collect();
        let mut st = IV;
        compress(&mut st, &msg[..64]);
        let mut block = [0u8; 64];
        block[..20].copy_from_slice(&msg[64..]);
        block[20] = 0x80;
        block[56..].copy_from_slice(&((HEADER_SIZE as u64) * 8).to_be_bytes());
        compress(&mut st, &block);
        let want = Sha256::digest(&msg);
        let got: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert_eq!(got.as_slice(), want.as_slice());
    }

    /// `cargo test --release -p nothings_gpu gpu_hashrate -- --ignored --nocapture`: raw speed with a
    /// target nothing can meet, so every batch is searched in full.
    #[test]
    #[ignore]
    fn gpu_hashrate() {
        let g = Gpu::new().expect("a GPU");
        let p = Prepared::from_parts(&[3; HEADER_SIZE], [0; 8]);
        let t = std::time::Instant::now();
        let batches = 16u32;
        for i in 0..batches {
            assert_eq!(g.search(&p, i * BATCH as u32).unwrap(), None);
        }
        let rate = (batches as u64 * BATCH) as f64 / t.elapsed().as_secs_f64();
        eprintln!("{}: {:.0} MH/s", g.name, rate / 1e6);
    }

    /// Needs an OpenCL GPU; skipped where there is none.
    #[test]
    fn gpu_agrees_with_cpu() {
        match Gpu::new() {
            Ok(g) => eprintln!("tested on {}", g.name),
            Err(e) if e.contains("no OpenCL GPU") => eprintln!("skipped: {e}"),
            Err(e) => panic!("{e}"),
        }
    }
}
