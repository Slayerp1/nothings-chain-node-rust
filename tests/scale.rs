//! How many peers one node carries. `hundreds_of_peers_are_served_and_hear_a_new_nonblock`
//! always runs; the thousand-peer version is ignored by default because it opens ~2000
//! sockets in one process (raise the limit first and use release mode):
//!
//!   ulimit -n 10240 && SCALE_PEERS=1000 cargo test --release --test scale -- --ignored --nocapture

use nothings_chain::chain::Chain;
use nothings_chain::genesis;
use nothings_chain::mempool::{Mempool, MempoolConfig};
use nothings_chain::net::guard::Limits;
use nothings_chain::net::node::{Node, NodeConfig};
use nothings_chain::net::secure::{Identity, establish_async};
use nothings_chain::net::wire::{FrameReader, InvKind, Message, PROTOCOL_VERSION, VersionMsg, encode_frame};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::storage::PersistentChain;
use nothings_chain::tx::{Transaction, TxOut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

const NOW: u64 = 1_802_000_000;
const T0: u64 = 1_800_000_000 - 100_000;

fn params() -> Params {
    Params { halving_interval: 1_000, ..Params::regtest() }
}

fn genesis_block() -> Nonblock {
    let mut g = genesis::build(&params(), T0, b"scale tests", 0);
    assert!(g.mine());
    g
}

fn next_block() -> Nonblock {
    let c = Chain::new(params(), &genesis_block(), NOW).unwrap();
    let lock = [7u8; 32];
    let mut b = Nonblock {
        header: NonblockHeader { version: Nonblock::VERSION, prev: c.tip_hash(), merkle_root: [0; 32], time: T0 + 600, bits: c.next_bits(&c.tip_hash()).unwrap(), nonce: 0 },
        txs: vec![Transaction::new_coinbase(1, vec![TxOut { value: params().subsidy(1), lock }])],
    };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

/// One light client: handshake, then count every nonblock announcement it hears.
async fn client(addr: std::net::SocketAddr, nonce: u64, up: Arc<AtomicUsize>, heard: Arc<AtomicUsize>) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let sec = establish_async(stream, true, &Identity::generate(), params().magic, Duration::from_secs(120)).await.expect("noise handshake");
    let (mut r, mut w) = (sec.reader, sec.writer);
    let v = Message::Version(VersionMsg {
        protocol: PROTOCOL_VERSION,
        services: 0,
        time: NOW,
        nonce,
        genesis: genesis_block().header.hash(),
        height: 0,
        listen_port: 0,
        relay: true,
        seen_ip: None,
        user_agent: "scale".into(),
    });
    w.send(&encode_frame(params().magic, &v)).await.unwrap();
    let mut frames = FrameReader::new(params().magic);
    let mut buf = Vec::new();
    let (mut got_version, mut got_verack, mut announced, mut counted) = (false, false, false, false);
    loop {
        if r.read_plain(&mut buf).await.is_err() {
            return;
        }
        frames.feed(&buf);
        buf.clear();
        while let Ok(Some((m, _))) = frames.next_message() {
            match m {
                Message::Version(_) => got_version = true,
                Message::Verack => got_verack = true,
                Message::Inv(items) if items.iter().any(|i| i.kind == InvKind::Nonblock) => {
                    if !counted {
                        counted = true;
                        heard.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Message::Ping(n) => w.send(&encode_frame(params().magic, &Message::Pong(n))).await.unwrap(),
                _ => {}
            }
            if got_version && got_verack && !announced {
                announced = true;
                w.send(&encode_frame(params().magic, &Message::Verack)).await.unwrap();
                up.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn process_stats() -> (usize, usize) {
    let pid = std::process::id().to_string();
    let threads = std::process::Command::new("ps").args(["-M", "-p", &pid]).output().map(|o| String::from_utf8_lossy(&o.stdout).lines().count().saturating_sub(1)).unwrap_or(0);
    let rss_kb = std::process::Command::new("ps").args(["-o", "rss=", "-p", &pid]).output().ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<usize>().ok()).unwrap_or(0);
    (threads, rss_kb / 1024)
}

fn run(n: usize, max_threads: usize) {
    let dir = tempfile::tempdir().unwrap();
    let pc = PersistentChain::open(params(), dir.path(), &genesis_block(), NOW).unwrap();
    let cfg = NodeConfig {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        clock: Arc::new(|| NOW),
        limits: Limits { max_inbound: n + 50, max_outbound: 8, max_per_ip: n + 50 },
        handshake_timeout: Duration::from_secs(120),
        target_outbound: 0,
        feeler_every: Duration::ZERO,
        ..NodeConfig::default()
    };
    let node = Node::start(cfg, pc, Mempool::new(MempoolConfig::for_params(&params()))).unwrap();
    let addr = node.local_addr().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let (up, heard) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let t0 = Instant::now();
    // Peers arrive in waves, as they do on a real network: a single instant burst of
    // thousands of SYNs overflows the kernel's accept queue (kern.ipc.somaxconn, 128 on
    // macOS) before any user-space code can help, whatever the node asks for.
    let wave = std::env::var("SCALE_WAVE").ok().and_then(|v| v.parse().ok()).unwrap_or(100usize);
    for start in (0..n).step_by(wave) {
        for i in start..(start + wave).min(n) {
            rt.spawn(client(addr, 1_000_000 + i as u64, up.clone(), heard.clone()));
        }
        let want = (start + wave).min(n);
        let wave_end = Instant::now() + Duration::from_secs(120);
        while up.load(Ordering::Relaxed) < want {
            assert!(Instant::now() < wave_end, "wave stuck at {} of {}", up.load(Ordering::Relaxed), want);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let end = Instant::now() + Duration::from_secs(300);
    while node.peer_count() < n || up.load(Ordering::Relaxed) < n {
        assert!(Instant::now() < end, "only {} of {} peers came up ({} handshakes seen by clients)", node.peer_count(), n, up.load(Ordering::Relaxed));
        std::thread::sleep(Duration::from_millis(50));
    }
    let connect_time = t0.elapsed();
    let (threads, rss) = process_stats();

    let t1 = Instant::now();
    node.submit_nonblock(&next_block()).expect("extend the tip");
    while heard.load(Ordering::Relaxed) < n {
        assert!(t1.elapsed() < Duration::from_secs(60), "only {} of {} peers heard the new nonblock", heard.load(Ordering::Relaxed), n);
        std::thread::sleep(Duration::from_millis(5));
    }
    let relay = t1.elapsed();
    println!("SCALE peers={n} connect_all={connect_time:?} relay_to_all={relay:?} process_threads={threads} (clients+node) rss={rss} MiB");
    assert!(threads <= max_threads, "{threads} threads for {n} peers: threads must not scale with peers");
    assert_eq!(node.peer_count(), n);
    rt.shutdown_background();
}

#[test]
fn hundreds_of_peers_are_served_and_hear_a_new_nonblock() {
    run(100, 60);
}

#[test]
#[ignore = "opens ~2000 sockets: ulimit -n 10240 and release mode"]
fn a_thousand_peers() {
    let n = std::env::var("SCALE_PEERS").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
    run(n, 80);
}
