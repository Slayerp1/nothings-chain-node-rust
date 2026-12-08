//! CPU miner. It needs only a public lock (an address), never a key: the reward goes to
//! whoever holds the matching recovery phrase.
//!
//! A supervisor thread watches the tip; workers search nonces on a template built from the
//! current mempool and, when the 32-bit nonce space runs out (it does at mainnet difficulty),
//! roll an extra nonce in the coinbase memo. A found nonblock goes in through
//! `Node::submit_nonblock`, the same path the network uses, so it is relayed and the mempool
//! is pruned.

use crate::chain::{ChainError, Outcome};
use crate::hash::Hash256;
use crate::mempool::Template;
use crate::net::node::Node;
use crate::nonblock::{HEADER_SIZE, Nonblock, NonblockHeader};
use crate::pow::bits_to_target;
use crate::tx::{Transaction, TxOut};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Rebuild the template at least this often so fees and the clock stay fresh.
const REFRESH: Duration = Duration::from_secs(30);
const TIP_POLL: Duration = Duration::from_millis(200);
/// Hashes between checks of the stop flag and the job counter.
const CHECK_EVERY: u32 = 1 << 16;

/// Fast proof-of-work check for one header while only the nonce changes: the first 64 bytes of
/// the header are hashed once, the target is converted once, and nothing is allocated per try.
pub struct Searcher {
    base: Sha256,
    tail: [u8; HEADER_SIZE - 64],
    /// Target as a little-endian 256-bit number (the hash is compared the same way).
    target: [u8; 32],
}

impl Searcher {
    pub fn new(h: &NonblockHeader) -> Option<Searcher> {
        let enc = h.encode();
        let t = bits_to_target(h.bits)?.to_bytes_le();
        let mut target = [0u8; 32];
        if t.len() > 32 {
            target = [0xff; 32];
        } else {
            target[..t.len()].copy_from_slice(&t);
        }
        Some(Searcher { base: Sha256::new_with_prefix(&enc[..64]), tail: enc[64..].try_into().expect("84 bytes"), target })
    }

    /// Same answer as `NonblockHeader::pow_valid` with this nonce.
    pub fn check(&self, nonce: u32) -> bool {
        let mut tail = self.tail;
        tail[HEADER_SIZE - 64 - 4..].copy_from_slice(&nonce.to_le_bytes());
        let first = self.base.clone().chain_update(tail).finalize();
        let second = Sha256::digest(first);
        for i in (0..32).rev() {
            if second[i] != self.target[i] {
                return second[i] < self.target[i];
            }
        }
        true
    }
}

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The GPU thread: same loop as a CPU worker, but a whole batch of nonces per call. The GPU is
/// created inside the thread (OpenCL handles stay on one thread); the outcome of start-up goes
/// back through `ready`. Every nonce the GPU reports is re-checked on the CPU before submitting.
#[allow(clippy::too_many_arguments)]
fn gpu_worker(node: Arc<Node>, lock: Hash256, tag: Vec<u8>, clock: Clock, stop: Arc<AtomicBool>, stats: Arc<MinerStats>, job: Arc<AtomicU64>, ready: std::sync::mpsc::Sender<Result<String, String>>) {
    let gpu = match crate::gpu::Gpu::new() {
        Ok(g) => g,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(gpu.name.clone()));
    let mut extra = GPU_EXTRA;
    while !stop.load(Ordering::Relaxed) {
        let my_job = job.load(Ordering::SeqCst);
        let mut nb = match build_candidate(&node, lock, &tag, extra, clock()) {
            Ok(nb) => nb,
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let (Some(check), Some(prep)) = (Searcher::new(&nb.header), crate::gpu::prepare(&nb.header)) else { continue };
        let mut base: u64 = 0;
        while base < (1u64 << 32) {
            match gpu.search(&prep, base as u32) {
                Ok(Some(nonce)) => {
                    if check.check(nonce) {
                        nb.header.nonce = nonce;
                        submit(&node, &nb, &stats, &job);
                    } else {
                        eprintln!("GPU     : reported nonce {nonce} failed the CPU check, ignored");
                    }
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("GPU     : stopped ({e})");
                    return;
                }
            }
            stats.hashes.fetch_add(crate::gpu::BATCH, Ordering::Relaxed);
            base += crate::gpu::BATCH;
            if stop.load(Ordering::Relaxed) || job.load(Ordering::SeqCst) != my_job {
                break;
            }
        }
        extra += 1; // nonce space used up, a found block, or a new tip: fresh coinbase either way
    }
}

/// Hand a solved nonblock to the node and count the outcome.
///
/// A solution whose parent is no longer the tip is dropped without counting: the chain moved
/// on while it was being found, most often because another thread of this miner had just won
/// (on an easy test network, many threads solve the same height within milliseconds). Only a
/// nonblock refused while it was still built on the tip counts as stale: another node really
/// found one first. A win tells every other thread to start on the new tip at once.
fn submit(node: &Node, nb: &Nonblock, stats: &MinerStats, job: &AtomicU64) {
    if node.with_chain(|pc| pc.chain().tip_hash()) != nb.header.prev {
        return;
    }
    match node.submit_nonblock(nb) {
        Ok(Outcome::Extended | Outcome::Reorg { .. }) => {
            stats.found.fetch_add(1, Ordering::Relaxed);
            job.fetch_add(1, Ordering::SeqCst);
        }
        _ => {
            stats.stale.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
pub struct MinerStats {
    pub hashes: AtomicU64,
    pub found: AtomicU64,
    /// Nonblocks we mined that the node refused (another one won the race first, usually).
    pub stale: AtomicU64,
}

pub struct Miner {
    stop: Arc<AtomicBool>,
    pub stats: Arc<MinerStats>,
    started: Instant,
    handles: Vec<JoinHandle<()>>,
}

/// A candidate nonblock on the current tip paying `lock`: mempool transactions, a coinbase worth
/// subsidy plus their fees, `extra` in the coinbase memo. Checked with `dry_run` (everything but
/// proof of work), so work is never spent on an invalid template.
///
/// If the template with mempool transactions fails that check, the mempool is out of step with
/// the chain (it should never be, but one bad entry must not stop mining for good): entries that
/// no longer fit are dropped, and meanwhile a nonblock with only the coinbase is mined.
pub fn build_candidate(node: &Node, lock: Hash256, tag: &[u8], extra: u64, now: u64) -> Result<Nonblock, ChainError> {
    let tpl = node.with_mempool(|m| m.template_for_next());
    match assemble(node, lock, tag, extra, now, &tpl) {
        Err(e) if !tpl.txs.is_empty() => {
            note_fallback(&e);
            node.revalidate_mempool();
            assemble(node, lock, tag, extra, now, &Template::default())
        }
        r => r,
    }
}

fn assemble(node: &Node, lock: Hash256, tag: &[u8], extra: u64, now: u64, tpl: &Template) -> Result<Nonblock, ChainError> {
    node.with_chain(|pc| {
        let c = pc.chain();
        let tip = c.tip_hash();
        let height = c.height() + 1;
        let mut cb = Transaction::new_coinbase(height, vec![TxOut { value: c.params.subsidy(height) + tpl.fees, lock }]);
        cb.memo = tag.iter().copied().chain(extra.to_le_bytes()).collect();
        let mut txs = vec![cb];
        txs.extend(tpl.txs.iter().map(|t| (**t).clone()));
        let time = now.max(c.median_time_past(&tip)? + 1);
        let mut nb = Nonblock { header: NonblockHeader { version: c.next_version(), prev: tip, merkle_root: [0; 32], time, bits: c.next_bits(&tip)?, nonce: 0 }, txs };
        nb.header.merkle_root = nb.compute_merkle_root().expect("coinbase present");
        c.dry_run(&nb, now)?;
        Ok(nb)
    })
}

/// Say (at most once a minute) that the mempool's template was refused.
fn note_fallback(e: &ChainError) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60 && LAST.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        eprintln!("miner   : the waiting payments do not fit the chain ({e}); mining without them while they are re-checked");
    }
}

/// Coinbase extra-nonce range of the GPU thread, far from the CPU threads' small counters.
const GPU_EXTRA: u64 = 1 << 48;

impl Miner {
    pub fn start(node: Arc<Node>, lock: Hash256, threads: usize, tag: &[u8], clock: Clock) -> Miner {
        Self::start_with(node, lock, threads, false, tag, clock)
    }

    /// `gpu`: also search nonces on the best OpenCL GPU. With a GPU, `threads` may be 0.
    pub fn start_with(node: Arc<Node>, lock: Hash256, threads: usize, gpu: bool, tag: &[u8], clock: Clock) -> Miner {
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(MinerStats::default());
        let job = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        let mut gpu_ok = false;

        if gpu {
            let (node, stop, stats, job, clock, tag) = (node.clone(), stop.clone(), stats.clone(), job.clone(), clock.clone(), tag.to_vec());
            let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
            handles.push(thread::spawn(move || gpu_worker(node, lock, tag, clock, stop, stats, job, tx)));
            match rx.recv() {
                Ok(Ok(name)) => {
                    println!("GPU     : {name}");
                    gpu_ok = true;
                }
                Ok(Err(e)) => eprintln!("GPU     : unavailable, mining on CPU only ({e})"),
                Err(_) => eprintln!("GPU     : worker died during start-up, mining on CPU only"),
            }
        }
        let threads = if gpu_ok { threads } else { threads.max(1) };
        Self::spawn_cpu(node, lock, threads, tag, clock, stop, stats, job, handles)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_cpu(
        node: Arc<Node>,
        lock: Hash256,
        threads: usize,
        tag: &[u8],
        clock: Clock,
        stop: Arc<AtomicBool>,
        stats: Arc<MinerStats>,
        job: Arc<AtomicU64>,
        mut handles: Vec<JoinHandle<()>>,
    ) -> Miner {
        {
            let (node, stop, job) = (node.clone(), stop.clone(), job.clone());
            handles.push(thread::spawn(move || {
                let mut tip = node.with_chain(|pc| pc.chain().tip_hash());
                let mut since = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    thread::sleep(TIP_POLL);
                    let now_tip = node.with_chain(|pc| pc.chain().tip_hash());
                    if now_tip != tip || since.elapsed() >= REFRESH {
                        tip = now_tip;
                        since = Instant::now();
                        job.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }

        for id in 0..threads as u64 {
            let (node, stop, stats, job, clock, tag) = (node.clone(), stop.clone(), stats.clone(), job.clone(), clock.clone(), tag.to_vec());
            handles.push(thread::spawn(move || {
                let mut extra = id;
                while !stop.load(Ordering::Relaxed) {
                    let my_job = job.load(Ordering::SeqCst);
                    let mut nb = match build_candidate(&node, lock, &tag, extra, clock()) {
                        Ok(nb) => nb,
                        Err(_) => {
                            thread::sleep(Duration::from_millis(100)); // tip moved under us, or nothing to do yet
                            continue;
                        }
                    };
                    let mut nonce: u32 = 0;
                    let Some(mut search) = Searcher::new(&nb.header) else { continue };
                    'search: loop {
                        for _ in 0..CHECK_EVERY {
                            if search.check(nonce) {
                                nb.header.nonce = nonce;
                                submit(&node, &nb, &stats, &job);
                                break 'search;
                            }
                            nonce = nonce.wrapping_add(1);
                            if nonce == 0 {
                                // Nonce space exhausted: change the coinbase, so a new merkle root.
                                extra += threads as u64;
                                match build_candidate(&node, lock, &tag, extra, clock()) {
                                    Ok(n) => match Searcher::new(&n.header) {
                                        Some(se) => (nb, search) = (n, se),
                                        None => break 'search,
                                    },
                                    Err(_) => break 'search,
                                }
                            }
                        }
                        stats.hashes.fetch_add(u64::from(CHECK_EVERY), Ordering::Relaxed);
                        if stop.load(Ordering::Relaxed) || job.load(Ordering::SeqCst) != my_job {
                            break;
                        }
                    }
                    extra += threads as u64;
                }
            }));
        }
        Miner { stop, stats, started: Instant::now(), handles }
    }

    /// Hashes per second since the miner started (CPU and GPU together).
    pub fn hashrate(&self) -> f64 {
        self.stats.hashes.load(Ordering::Relaxed) as f64 / self.started.elapsed().as_secs_f64().max(0.001)
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles {
            let _ = h.join();
        }
    }
}
