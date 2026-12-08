//! Mines the mainnet genesis nonblock on an OpenCL GPU if there is one, else on all CPU cores.
//! Usage: cargo run --release --bin mine-genesis [unix_time]

#![forbid(unsafe_code)]

use nothings_chain::genesis::{MAINNET_MESSAGE, build};
use nothings_chain::gpu;
use nothings_chain::nonblock::Nonblock;
use nothings_chain::params::Params;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn report(b: &Nonblock, start: Instant) {
    let hash: String = b.header.hash().iter().rev().map(|x| format!("{x:02x}")).collect();
    println!("time  = {}\nnonce = {}\nhash  = {hash}", b.header.time, b.header.nonce);
    println!("elapsed {:?}", start.elapsed());
}

fn main() {
    let params = Params::mainnet();
    let mut time = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u32;
    match gpu::Gpu::new() {
        Ok(g) => {
            eprintln!("mining on {}", g.name);
            let start = Instant::now();
            loop {
                let mut b = build(&params, time, MAINNET_MESSAGE, 0);
                let prepared = gpu::prepare(&b.header).expect("genesis bits decode");
                for batch in 0..(1u64 << 32) / gpu::BATCH {
                    if let Some(nonce) = g.search(&prepared, (batch * gpu::BATCH) as u32).expect("GPU search") {
                        b.header.nonce = nonce;
                        assert!(b.header.pow_valid(), "the GPU result must pass the consensus check");
                        report(&b, start);
                        return;
                    }
                }
                time += 1;
            }
        }
        Err(e) => eprintln!("no GPU ({e}); mining on the CPU"),
    }
    loop {
        let found = Arc::new(AtomicBool::new(false));
        let result = Arc::new(Mutex::new(None));
        let hashes = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let (found, result, hashes, params) = (found.clone(), result.clone(), hashes.clone(), params.clone());
                std::thread::spawn(move || {
                    let mut b = build(&params, time, MAINNET_MESSAGE, 0);
                    let mut nonce = t;
                    let mut n = 0u64;
                    loop {
                        b.header.nonce = nonce;
                        n += 1;
                        if b.header.pow_valid() {
                            *result.lock().unwrap() = Some(nonce);
                            found.store(true, Ordering::SeqCst);
                            break;
                        }
                        if n.is_multiple_of(1_000_000) {
                            hashes.fetch_add(1_000_000, Ordering::Relaxed);
                            if found.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        match nonce.checked_add(threads) {
                            Some(x) => nonce = x,
                            None => break,
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        if let Some(nonce) = *result.lock().unwrap() {
            report(&build(&params, time, MAINNET_MESSAGE, nonce), start);
            eprintln!("~{} Mhash", hashes.load(Ordering::Relaxed) / 1_000_000);
            return;
        }
        eprintln!("nonce space exhausted at time {time}; bumping time");
        time += 1;
    }
}
