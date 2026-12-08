//! The chain's side of GPU mining. The OpenCL code, the only `unsafe` the miner needs, lives in
//! the `nothings_gpu` crate (`crates/gpu`); this module turns a chain header into its input.

pub use nothings_gpu::{BATCH, Gpu, Prepared};

use crate::nonblock::NonblockHeader;
use crate::pow::bits_to_target;

/// Everything the kernel needs for `h`, nonce aside. `None` if its `bits` do not decode.
pub fn prepare(h: &NonblockHeader) -> Option<Prepared> {
    let t = bits_to_target(h.bits)?.to_bytes_le();
    let mut target = [0xff; 32];
    if t.len() <= 32 {
        target = [0; 32];
        target[..t.len()].copy_from_slice(&t);
    }
    Some(Prepared::new(&h.encode(), &target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::miner::Searcher;

    /// A real header at regtest difficulty: whatever the GPU reports, the CPU must accept.
    /// Needs an OpenCL GPU; skipped where there is none.
    #[test]
    fn a_gpu_nonce_passes_the_cpu_check() {
        let gpu = match Gpu::new() {
            Ok(g) => g,
            Err(e) if e.contains("no OpenCL GPU") => return eprintln!("skipped: {e}"),
            Err(e) => panic!("{e}"),
        };
        let h = NonblockHeader { version: 1, prev: [7; 32], merkle_root: [9; 32], time: 1_800_000_000, bits: 0x1d00_ffff, nonce: 0 };
        let easy = NonblockHeader { bits: 0x2000_ffff, ..h };
        let nonce = gpu.search(&prepare(&easy).unwrap(), 0).unwrap().expect("an easy target");
        assert!(Searcher::new(&easy).unwrap().check(nonce));
    }
}
