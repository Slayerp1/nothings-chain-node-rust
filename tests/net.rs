//! Real nodes talking over localhost TCP.

mod common;
use common::{Keypair, key, lock, sig_mut};
use nothings_chain::chain::Chain;
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{Mempool, MempoolConfig};
use nothings_chain::net::guard::Limits;
use nothings_chain::net::node::{Node, NodeConfig};
use nothings_chain::net::secure::{Identity, SecureReader, SecureWriter, establish};
use nothings_chain::net::wire::{FrameReader, InvItem, InvKind, Message, PROTOCOL_VERSION, VersionMsg, encode_frame};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::storage::PersistentChain;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOW: u64 = 1_802_000_000;
const T0: u64 = 1_800_000_000 - 100_000;

fn params() -> Params {
    Params { halving_interval: 1_000, ..Params::regtest() }
}
fn genesis_block() -> Nonblock {
    let mut g = genesis::build(&params(), T0, b"net tests", 0);
    assert!(g.mine());
    g
}

fn mine_on(c: &Chain, parent: Hash256, height: u64, salt: u64, txs: Vec<Transaction>, fees: u64) -> Nonblock {
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: c.params.subsidy(height) + fees, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

/// `n` nonblocks on top of `from` (a memory chain used only to generate them).
fn generate(from: &mut Chain, n: u64, salt: u64) -> Vec<Nonblock> {
    (0..n)
        .map(|_| {
            let h = from.height() + 1;
            let b = mine_on(from, from.tip_hash(), h, salt, vec![], 0);
            from.accept_nonblock(&b, NOW).unwrap();
            b
        })
        .collect()
}

fn memory_chain() -> Chain {
    Chain::new(params(), &genesis_block(), NOW).unwrap()
}

fn persistent(dir: &std::path::Path, blocks: &[Nonblock]) -> PersistentChain {
    let mut pc = PersistentChain::open(params(), dir, &genesis_block(), NOW).unwrap();
    for chunk in blocks.chunks(500) {
        for r in pc.accept_nonblocks(chunk, NOW).unwrap() {
            r.unwrap();
        }
    }
    pc.drain_changes();
    pc
}

fn config() -> NodeConfig {
    NodeConfig {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        clock: Arc::new(|| NOW),
        reconnect_every: Duration::from_millis(200),
        handshake_timeout: Duration::from_secs(3),
        limits: Limits { max_inbound: 16, max_outbound: 8, max_per_ip: 16 },
        // Counted outbound peers in most tests are the ordinary ones; the tests of the
        // nonblocks-only connections turn them on.
        block_relay_outbound: 0,
        ..NodeConfig::default()
    }
}

fn start(dir: &std::path::Path, blocks: &[Nonblock], cfg: NodeConfig) -> Node {
    let pc = persistent(dir, blocks);
    let pool = Mempool::new(MempoolConfig::for_params(&params()));
    Node::start(cfg, pc, pool).unwrap()
}

fn height(n: &Node) -> u64 {
    n.with_chain(|c| c.chain().height())
}
fn tip(n: &Node) -> Hash256 {
    n.with_chain(|c| c.chain().tip_hash())
}

fn wait_until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for: {what}");
}

/// Fees below were first written for ~170-byte transactions and are scaled by this. A
/// hybrid-signed input is now about 37 KB, so at the default floor (10 units per kB) a
/// one-input payment needs about 400 units: every fee here clears it except a zero one.
const FEE_SCALE: u64 = 24;

fn spend_cb(cb: &Nonblock, to: &Keypair, fee: u64) -> Transaction {
    let fee = fee * FEE_SCALE;
    let val = cb.txs[0].outputs[0].value;
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txs[0].txid(), vout: 0 }, key(1).public())],
        outputs: vec![TxOut { value: val - fee, lock: lock(to) }],
        memo: vec![],
        lock_time: 0,
    };
    tx.sign_input(0, &key(1), params().chain_id, &[val]);
    tx
}

// ───────────── a raw client, for abuse tests ─────────────

struct Raw {
    r: SecureReader,
    w: SecureWriter,
    fr: FrameReader,
}

impl Raw {
    /// Dial `addr` and complete the encrypted handshake as an ordinary peer.
    fn connect(addr: SocketAddr) -> Raw {
        Raw::over(TcpStream::connect(addr).unwrap(), true)
    }
    /// `None` if the node refuses us before the encrypted handshake can finish.
    fn try_connect(addr: SocketAddr) -> Option<Raw> {
        let s = TcpStream::connect(addr).ok()?;
        let sec = establish(s, true, &Identity::generate(), params().magic, Duration::from_secs(3)).ok()?;
        sec.reader.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        Some(Raw { r: sec.reader, w: sec.writer, fr: FrameReader::new(params().magic) })
    }
    fn over(s: TcpStream, initiator: bool) -> Raw {
        let sec = establish(s, initiator, &Identity::generate(), params().magic, Duration::from_secs(5)).expect("encrypted handshake");
        sec.reader.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        Raw { r: sec.reader, w: sec.writer, fr: FrameReader::new(params().magic) }
    }
    fn send(&mut self, m: &Message) {
        let _ = self.w.send(&encode_frame(params().magic, m));
    }
    /// Bytes sent INSIDE the encrypted channel (so the node sees them as protocol data).
    fn send_bytes(&mut self, b: &[u8]) {
        let _ = self.w.send(b);
    }
    /// Next message within `secs`; `None` on timeout; a closed socket is `Err`.
    fn recv(&mut self, secs: u64) -> Result<Option<Message>, ()> {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            match self.fr.poll(&mut self.r) {
                Ok(Some((m, _))) => return Ok(Some(m)),
                Ok(None) => {}
                Err(_) => return Err(()),
            }
        }
        Ok(None)
    }
    fn version(nonce: u64) -> Message {
        Message::Version(VersionMsg {
            protocol: PROTOCOL_VERSION,
            services: 0,
            time: NOW,
            nonce,
            genesis: genesis_block().header.hash(),
            height: 0,
            listen_port: 0,
            relay: true,
            seen_ip: None,
            user_agent: "raw".into(),
        })
    }
    /// Complete a handshake as an ordinary (empty) peer.
    fn handshake(&mut self, nonce: u64) {
        self.handshake_with(Raw::version(nonce));
    }
    /// Complete a handshake with a version message of our own making.
    fn handshake_with(&mut self, version: Message) {
        self.send(&version);
        let mut got_version = false;
        let mut got_verack = false;
        while !(got_version && got_verack) {
            match self.recv(3).expect("node must stay connected during the handshake") {
                Some(Message::Version(_)) => got_version = true,
                Some(Message::Verack) => got_verack = true,
                Some(_) => {}
                None => panic!("handshake stalled"),
            }
        }
        self.send(&Message::Verack);
    }
    /// One non-blocking look at the socket.
    fn poll_once(&mut self) -> Result<Option<Message>, ()> {
        match self.fr.poll(&mut self.r) {
            Ok(Some((m, _))) => Ok(Some(m)),
            Ok(None) => Ok(None),
            Err(_) => Err(()),
        }
    }
    /// True once the node has hung up on us.
    fn is_dropped(&mut self, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.recv(1).is_err() {
                return true;
            }
        }
        false
    }
}

// ───────────── honest behaviour ─────────────

#[test]
fn a_new_node_downloads_the_whole_chain_across_several_header_batches() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 2_150, 0); // more than one 2000-header batch
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &blocks, config());
    let b = start(db.path(), &[], NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], ..config() });
    // An honest peer must be able to send a whole chain at full speed: answers to our
    // own requests are not charged against its message budget.
    wait_until("B reaches A's height", 60, || height(&b) == 2_150);
    assert!(!a.is_banned("127.0.0.1".parse().unwrap()) && !b.is_banned("127.0.0.1".parse().unwrap()));
    assert_eq!(tip(&b), tip(&a));
    b.with_chain(|c| c.verify_all().unwrap());
    assert_eq!(a.peer_count(), 1);
    assert_eq!(b.peer_count(), 1);
}

#[test]
fn transactions_and_new_nonblocks_travel_between_peers() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &blocks, config());
    let b = start(db.path(), &blocks, NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], ..config() });
    wait_until("handshake", 10, || a.peer_count() == 1 && b.peer_count() == 1);

    // A transaction submitted at A reaches B's mempool.
    let tx = spend_cb(&blocks[0], &key(2), 2_000);
    a.submit_tx(tx.clone()).unwrap();
    wait_until("B has the transaction", 10, || b.with_mempool(|m| m.contains(&tx.txid())));

    // A nonblock mined at B (containing it) reaches A, and both pools empty.
    let nb = b.with_chain(|c| {
        let ch = c.chain();
        let mut all = vec![Transaction::new_coinbase(ch.height() + 1, vec![TxOut { value: ch.params.subsidy(ch.height() + 1) + 2_000, lock: lock(&key(1)) }])];
        all.push(tx.clone());
        let mut nb = Nonblock {
            header: NonblockHeader {
                version: Transaction::VERSION,
                prev: ch.tip_hash(),
                merkle_root: [0; 32],
                time: T0 + (ch.height() + 1) * 600,
                bits: ch.next_bits(&ch.tip_hash()).unwrap(),
                nonce: 0,
            },
            txs: all,
        };
        nb.header.merkle_root = nb.compute_merkle_root().unwrap();
        assert!(nb.mine());
        nb
    });
    b.submit_nonblock(&nb).unwrap();
    wait_until("A connects the nonblock", 10, || height(&a) == 13);
    assert_eq!(tip(&a), tip(&b));
    wait_until("pools drop the confirmed transaction", 10, || a.with_mempool(|m| m.is_empty()) && b.with_mempool(|m| m.is_empty()));

    // And the other way: a transaction submitted at B reaches A.
    let tx2 = spend_cb(&blocks[1], &key(3), 3_000);
    b.submit_tx(tx2.clone()).unwrap();
    wait_until("A has it", 10, || a.with_mempool(|m| m.contains(&tx2.txid())));
}

#[test]
fn a_peer_joining_late_is_told_what_is_already_in_the_mempool() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &blocks, config());
    let tx = spend_cb(&blocks[0], &key(2), 2_000);
    a.submit_tx(tx.clone()).unwrap();
    let b = start(db.path(), &blocks, NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], ..config() });
    wait_until("B learns the pending transaction", 10, || b.with_mempool(|m| m.contains(&tx.txid())));
}

#[test]
fn a_node_on_a_lighter_branch_switches_to_the_heavier_one() {
    let mut common = memory_chain();
    let prefix = generate(&mut common, 10, 0);
    let mut chain_a = Chain::new(params(), &genesis_block(), NOW).unwrap();
    for b in &prefix {
        chain_a.accept_nonblock(b, NOW).unwrap();
    }
    let mut chain_b = Chain::new(params(), &genesis_block(), NOW).unwrap();
    for b in &prefix {
        chain_b.accept_nonblock(b, NOW).unwrap();
    }
    let a_only = generate(&mut chain_a, 3, 5); // 10 + 3
    let b_only = generate(&mut chain_b, 6, 9); // 10 + 6: heavier
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[prefix.clone(), a_only].concat(), config());
    let b = start(db.path(), &[prefix, b_only].concat(), config());
    assert_ne!(tip(&a), tip(&b));
    a.connect(b.local_addr().unwrap());
    wait_until("A reorganises onto B's chain", 30, || tip(&a) == tip(&b));
    assert_eq!(height(&a), 16);
    a.with_chain(|c| c.verify_all().unwrap());
}

#[test]
fn a_deep_but_heavier_branch_is_still_downloaded_through_its_headers() {
    // B's branch forks at genesis, so its first nonblocks are far below A's anti-DoS floor
    // (A's tip less 144 nonblocks). Its headers show more total work, which vouches for them.
    let mut chain_a = memory_chain();
    let mut chain_b = memory_chain();
    let a_blocks = generate(&mut chain_a, 150, 0);
    let b_blocks = generate(&mut chain_b, 160, 3);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &a_blocks, config());
    let b = start(db.path(), &b_blocks, config());
    a.connect(b.local_addr().unwrap());
    wait_until("A reorganises 150 deep onto B's heavier chain", 60, || tip(&a) == tip(&b));
    assert_eq!(height(&a), 160);
    a.with_chain(|c| c.verify_all().unwrap());
}

// ───────────── abuse ─────────────

#[test]
fn a_weak_fork_from_long_ago_is_neither_downloaded_nor_stored() {
    // The disk-filling attack: fork from genesis at the old, easy difficulty and offer the
    // nonblocks. Below the floor, the headers lead to no request and a pushed body to no write.
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 160, 0);
    let mut fork_chain = memory_chain();
    let fork = generate(&mut fork_chain, 5, 7);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(11);
    r.send(&Message::Headers(fork.iter().map(|b| b.header.clone()).collect()));
    let fork_ids: Vec<Hash256> = fork.iter().map(|b| b.header.hash()).collect();
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        if let Ok(Some(Message::GetData(items))) = r.recv(1) {
            assert!(items.iter().all(|i| !fork_ids.contains(&i.hash)), "a weak branch must not be fetched");
        }
    }
    // Pushed anyway: refused before it is written, and only an unsolicited-data penalty.
    r.send(&Message::Nonblock(fork[0].clone()));
    std::thread::sleep(Duration::from_millis(500));
    assert!(a.with_chain(|c| c.chain().entry(&fork_ids[0]).unwrap()).is_none(), "nothing stored");
    assert!(!a.is_banned("127.0.0.1".parse().unwrap()), "a weak branch is not proof of cheating");
    assert_eq!(height(&a), 160);
}

#[test]
fn headers_with_the_wrong_difficulty_get_the_sender_banned_before_any_body_is_asked_for() {
    // Easy-target headers with a valid hash for their own (wrong) bits used to make the node
    // download a 4 MB body per header before finding out.
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(12);
    let mut h = mine_on(&gen_chain, gen_chain.tip_hash(), 13, 0, vec![], 0).header;
    h.bits = 0x1f00_ffff; // within the limit, but not what height 13 requires
    while !h.pow_valid() {
        h.nonce += 1;
    }
    r.send(&Message::Headers(vec![h.clone()]));
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        match r.recv(1) {
            Ok(Some(Message::GetData(items))) => assert!(items.iter().all(|i| i.hash != h.hash()), "no body for a bad header"),
            Err(()) => break,
            _ => {}
        }
    }
    wait_until("banned", 5, || a.is_banned("127.0.0.1".parse().unwrap()));
}

#[test]
fn garbage_bad_magic_and_oversized_frames_get_the_sender_banned() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], config());
    let addr = a.local_addr().unwrap();
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    let mut r = Raw::connect(addr);
    r.send_bytes(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]);
    assert!(r.is_dropped(5), "wrong magic: hung up on");
    wait_until("banned", 5, || a.is_banned(ip));
    // The ban holds for new connections too.
    assert!(Raw::try_connect(addr).is_none(), "a banned address is refused before the handshake completes");
    // (a fresh node for the next kinds of abuse so the loopback ban does not interfere)
    let db = tempfile::tempdir().unwrap();
    let b = start(db.path(), &[], config());
    let mut big = Raw::connect(b.local_addr().unwrap());
    let mut f = params().magic.to_vec();
    let mut cmd = [0u8; 12];
    cmd[..4].copy_from_slice(b"ping");
    f.extend_from_slice(&cmd);
    f.extend_from_slice(&100_000_000u32.to_le_bytes());
    f.extend_from_slice(&[0; 4]);
    big.send_bytes(&f);
    assert!(big.is_dropped(5), "a 100 MB ping is refused from its header alone");
    wait_until("banned", 5, || b.is_banned(ip));
}

#[test]
fn speaking_before_the_handshake_or_twice_is_not_tolerated_but_other_networks_are_only_dropped() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], config());
    let addr = a.local_addr().unwrap();
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    // Another network's genesis: hung up on, but not banned (it is not an attack).
    let mut other = Raw::connect(addr);
    other.send(&Message::Version(VersionMsg {
        protocol: PROTOCOL_VERSION,
        services: 0,
        time: NOW,
        nonce: 77,
        genesis: [9; 32],
        height: 0,
        listen_port: 0,
        relay: true,
        seen_ip: None,
        user_agent: "x".into(),
    }));
    assert!(other.is_dropped(5));
    assert!(!a.is_banned(ip));

    // Our own nonce: the node talking to itself is dropped quietly too.
    // (checked in a dedicated test below)

    // A ping before any version: protocol violation, banned.
    let mut early = Raw::connect(addr);
    early.send(&Message::Ping(1));
    assert!(early.is_dropped(5));
    wait_until("banned for skipping the handshake", 5, || a.is_banned(ip));
}

#[test]
fn a_peer_that_sends_an_invalid_nonblock_is_banned_and_the_chain_is_untouched() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let before = tip(&a);
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(5);
    // Properly mined, correctly linked, but the coinbase claims one unit too much.
    let h = gen_chain.height() + 1;
    let greedy = {
        let c = &gen_chain;
        let mut all = vec![Transaction::new_coinbase(h, vec![TxOut { value: c.params.subsidy(h) + 1, lock: lock(&key(1)) }])];
        all.truncate(1);
        let mut nb = Nonblock {
            header: NonblockHeader { version: Transaction::VERSION, prev: c.tip_hash(), merkle_root: [0; 32], time: T0 + h * 600, bits: c.next_bits(&c.tip_hash()).unwrap(), nonce: 0 },
            txs: all,
        };
        nb.header.merkle_root = nb.compute_merkle_root().unwrap();
        assert!(nb.mine());
        nb
    };
    r.send(&Message::Nonblock(greedy));
    assert!(r.is_dropped(5));
    wait_until("banned", 5, || a.is_banned("127.0.0.1".parse().unwrap()));
    assert_eq!(tip(&a), before);
}

#[test]
fn repeated_invalid_transactions_add_up_to_a_ban() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(6);
    let mut dropped_after = 0;
    for i in 0..8u64 {
        // A validly shaped transaction with a forged signature.
        let mut tx = spend_cb(&blocks[(i % 5) as usize], &key(2), 1_000 + i);
        sig_mut(&mut tx, 0)[0] ^= 1;
        r.send(&Message::Tx(tx));
        if r.recv(1).is_err() {
            dropped_after = i + 1;
            break;
        }
    }
    assert!((4..=6).contains(&dropped_after), "20 points each, banned at 100: dropped after {dropped_after}");
    wait_until("banned", 5, || a.is_banned("127.0.0.1".parse().unwrap()));
}

#[test]
fn a_peer_over_its_message_budget_is_dropped_and_banned() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { msg_budget: (8.0, 0.0), ..config() }; // 8 messages, never refilled
    let a = start(da.path(), &[], cfg);
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.send(&Raw::version(8));
    r.send(&Message::Verack);
    for i in 0..40u64 {
        r.send(&Message::Ping(i));
    }
    assert!(r.is_dropped(5), "flooding gets the connection closed");
    wait_until("banned", 5, || a.is_banned("127.0.0.1".parse().unwrap()));
}

#[test]
fn inbound_connections_per_address_are_limited() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 16, max_outbound: 8, max_per_ip: 2 }, ..config() };
    let a = start(da.path(), &[], cfg);
    let addr = a.local_addr().unwrap();
    let mut c1 = Raw::connect(addr);
    let mut c2 = Raw::connect(addr);
    c1.handshake(11);
    c2.handshake(12);
    assert!(Raw::try_connect(addr).is_none(), "a third connection from one address is refused");
    // The first two are unharmed.
    c1.send(&Message::Ping(1));
    assert!(matches!(c1.recv(3), Ok(Some(Message::Pong(1)))));
}

#[test]
fn a_second_connection_from_the_same_node_is_closed() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], config());
    let addr = a.local_addr().unwrap();
    let mut first = Raw::connect(addr);
    first.handshake(77);
    // The same nonce from the same address: the same node twice. (From another address
    // it would be let in: a nonce is no proof of who sent it.)
    let mut second = Raw::connect(addr);
    second.send(&Raw::version(77));
    assert!(second.is_dropped(3), "a duplicate from one address is closed");
    first.send(&Message::Ping(5));
    assert!(matches!(first.recv(3), Ok(Some(Message::Pong(5)))), "the first connection stays");
}

#[test]
fn a_node_that_dials_itself_hangs_up() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], config());
    a.connect(a.local_addr().unwrap());
    wait_until("the dial really happened (our listener accepted it)", 10, || a.accepted_connections() >= 1);
    std::thread::sleep(Duration::from_millis(1_000));
    assert_eq!(a.peer_count(), 0, "same nonce on both ends: not a peer");
}

#[test]
fn a_peer_that_never_finishes_the_handshake_is_dropped() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { handshake_timeout: Duration::from_millis(800), ..config() };
    let a = start(da.path(), &[], cfg);
    let mut r = Raw::connect(a.local_addr().unwrap());
    assert!(r.is_dropped(5), "silence during the handshake is not tolerated");
    assert!(!a.is_banned("127.0.0.1".parse().unwrap()), "slow is not malicious");
}

#[test]
fn requests_are_answered_from_what_the_node_really_has() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 30, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(21);
    // Headers from a locator: everything after the fork point.
    r.send(&Message::GetHeaders { locator: vec![blocks[9].header.hash(), [0; 32]], stop: [0; 32] });
    let mut got = None;
    for _ in 0..40 {
        if let Ok(Some(Message::Headers(h))) = r.recv(1) {
            got = Some(h);
            break;
        }
    }
    let hs = got.expect("headers reply");
    assert_eq!(hs.len(), 20);
    assert_eq!(hs[0].hash(), blocks[10].header.hash());
    // A body, and a body it does not have.
    r.send(&Message::GetData(vec![InvItem { kind: InvKind::Nonblock, hash: blocks[3].header.hash() }, InvItem { kind: InvKind::Nonblock, hash: [5; 32] }]));
    let (mut body, mut missing) = (false, false);
    for _ in 0..40 {
        match r.recv(1) {
            Ok(Some(Message::Nonblock(nb))) => body = nb.header.hash() == blocks[3].header.hash(),
            Ok(Some(Message::NotFound(v))) => missing = v.len() == 1,
            _ => {}
        }
        if body && missing {
            break;
        }
    }
    assert!(body && missing);
}

// ───────────── the outgoing side: bandwidth, stalls, hostages, bursts ─────────────

/// Nonblocks whose coinbase carries a big memo: cheap to make, expensive to ship.
fn generate_fat(from: &mut Chain, n: u64, memo_len: usize) -> Vec<Nonblock> {
    (0..n)
        .map(|_| {
            let h = from.height() + 1;
            let mut cb = Transaction::new_coinbase(h, vec![TxOut { value: from.params.subsidy(h), lock: lock(&key(1)) }]);
            cb.memo = vec![0x42; memo_len];
            let mut b = Nonblock {
                header: NonblockHeader { version: Transaction::VERSION, prev: from.tip_hash(), merkle_root: [0; 32], time: T0 + h * 600, bits: from.next_bits(&from.tip_hash()).unwrap(), nonce: 0 },
                txs: vec![cb],
            };
            b.header.merkle_root = b.compute_merkle_root().unwrap();
            assert!(b.mine());
            from.accept_nonblock(&b, NOW).unwrap();
            b
        })
        .collect()
}

/// Store `blocks` in `dir`, close it, and start a node on the (cold-cache) reopened directory.
fn start_cold(dir: &std::path::Path, blocks: &[Nonblock], cfg: NodeConfig) -> Node {
    drop(persistent(dir, blocks));
    let pc = PersistentChain::open(params(), dir, &genesis_block(), NOW).unwrap();
    Node::start(cfg, pc, Mempool::new(MempoolConfig::for_params(&params()))).unwrap()
}

#[test]
fn answering_getheaders_reads_no_bodies_however_fat_the_nonblocks_are() {
    let mut gen_chain = memory_chain();
    let blocks = generate_fat(&mut gen_chain, 200, 60_000); // about 12 MB of bodies
    let da = tempfile::tempdir().unwrap();
    let a = start_cold(da.path(), &blocks, config());
    let before = a.with_chain(|c| c.cache_stats().nonblock_disk_reads);
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(31);
    r.send(&Message::GetHeaders { locator: vec![[0; 32]], stop: [0; 32] });
    let mut count = 0;
    for _ in 0..40 {
        if let Ok(Some(Message::Headers(h))) = r.recv(1) {
            count = h.len();
            break;
        }
    }
    assert_eq!(count, 200);
    let after = a.with_chain(|c| c.cache_stats().nonblock_disk_reads);
    assert_eq!(after, before, "200 headers were served from the index; no body was read");
}

#[test]
fn a_peer_that_requests_bodies_and_never_reads_cannot_stall_the_node() {
    let mut gen_chain = memory_chain();
    let blocks = generate_fat(&mut gen_chain, 400, 60_000); // 24 MB
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let cfg = NodeConfig { write_timeout: Duration::from_secs(1), serve_budget: (1e12, 1e12), ..config() };
    let a = start_cold(da.path(), &blocks, cfg);
    let b = start_cold(db.path(), &blocks, NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], ..config() });
    wait_until("honest peer connected", 10, || a.peer_count() == 1 && b.peer_count() == 1);

    // The hostage-taker: asks for hundreds of bodies and never reads a byte.
    let mut stuck = Raw::connect(a.local_addr().unwrap());
    stuck.handshake(41);
    for chunk in blocks.chunks(128) {
        stuck.send(&Message::GetData(chunk.iter().map(|b| InvItem { kind: InvKind::Nonblock, hash: b.header.hash() }).collect()));
    }
    std::thread::sleep(Duration::from_millis(300)); // let the node start writing to it

    // Meanwhile the node keeps working at full speed for everyone else.
    let tx = spend_cb(&blocks[0], &key(2), 2_000);
    let t = Instant::now();
    a.submit_tx(tx.clone()).unwrap();
    assert!(t.elapsed() < Duration::from_secs(1), "submit took {:?} with a stuck reader attached", t.elapsed());
    wait_until("the honest peer still hears about it", 5, || b.with_mempool(|m| m.contains(&tx.txid())));
    // And the stuck peer is eventually cut loose.
    wait_until("the stuck peer is dropped", 15, || a.peers().len() == 1);
}

#[test]
fn what_a_node_sends_back_is_budgeted_by_size() {
    let mut gen_chain = memory_chain();
    let blocks = generate_fat(&mut gen_chain, 60, 60_000);
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { serve_budget: (1_000_000.0, 0.0), ..config() }; // about 16 bodies, no refill
    let a = start_cold(da.path(), &blocks, cfg);
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(51);
    r.send(&Message::GetData(blocks.iter().take(60).map(|b| InvItem { kind: InvKind::Nonblock, hash: b.header.hash() }).collect()));
    let mut bodies = 0;
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if let Ok(Some(Message::Nonblock(_))) = r.recv(1) {
            bodies += 1;
        }
    }
    assert!((10..=20).contains(&bodies), "one small request must not become unlimited bandwidth: got {bodies} bodies");
}

#[test]
fn a_peer_that_withholds_requested_bodies_is_dropped_without_a_ban() {
    use std::net::TcpListener;
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 40, 0);
    let db = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { listen: None, request_timeout: Duration::from_millis(1_200), reconnect_every: Duration::from_millis(300), ..config() };
    let b = start(db.path(), &[], cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    b.connect(listener.local_addr().unwrap());

    // A fake peer: says it is at height 40, serves the headers, and then never sends a body.
    let (mut accepted, started) = (0, Instant::now());
    let mut conns: Vec<Raw> = Vec::new();
    while started.elapsed() < Duration::from_secs(6) && accepted < 2 {
        if let Ok((s, _)) = listener.accept() {
            s.set_nonblocking(false).unwrap();
            accepted += 1;
            conns.push(Raw::over(s, false));
            let r = conns.last_mut().unwrap();
            r.send(&Message::Version(VersionMsg {
                protocol: PROTOCOL_VERSION,
                services: 0,
                time: NOW,
                nonce: 900 + accepted,
                genesis: genesis_block().header.hash(),
                height: 40,
                listen_port: 0,
                relay: true,
                seen_ip: None,
                user_agent: "liar".into(),
            }));
            r.send(&Message::Verack);
        }
        for r in conns.iter_mut() {
            while let Ok(Some(m)) = r.poll_once() {
                if let Message::GetHeaders { .. } = m {
                    r.send(&Message::Headers(blocks.iter().map(|b| b.header.clone()).collect()));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(accepted >= 2, "the node must drop the stalling peer (and, being persistent, dial again)");
    assert_eq!(height(&b), 0, "nothing was delivered");
    assert!(!b.is_banned("127.0.0.1".parse().unwrap()), "slow is not malicious");
}

#[test]
fn easy_target_blocks_and_unconnected_blocks_cost_the_sender() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    // A header claiming a target far easier than the network allows: its "proof of work" is free.
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(61);
    let mut cheat = Nonblock {
        header: NonblockHeader { version: Transaction::VERSION, prev: gen_chain.tip_hash(), merkle_root: [0; 32], time: T0 + 99_999, bits: 0x2100_ffff, nonce: 0 },
        txs: vec![Transaction::new_coinbase(13, vec![TxOut { value: 1, lock: [0; 32] }])],
    };
    cheat.header.merkle_root = cheat.compute_merkle_root().unwrap();
    assert!(cheat.header.pow_valid(), "the cheat passes its own, trivial, target");
    r.send(&Message::Nonblock(cheat));
    assert!(r.is_dropped(5));
    wait_until("banned", 5, || a.is_banned(ip));

    // Real work, but a parent nobody knows: each one costs points, so a flood ends in a ban.
    let db = tempfile::tempdir().unwrap();
    let b = start(db.path(), &blocks, config());
    let mut o = Raw::connect(b.local_addr().unwrap());
    o.handshake(62);
    let mut dropped = false;
    for i in 0..30u64 {
        let mut orphan = Nonblock {
            header: NonblockHeader { version: Transaction::VERSION, prev: [i as u8 + 1; 32], merkle_root: [0; 32], time: T0 + 5, bits: params().pow_limit_bits, nonce: 0 },
            txs: vec![Transaction::new_coinbase(i + 100, vec![TxOut { value: 1, lock: [0; 32] }])],
        };
        orphan.header.merkle_root = orphan.compute_merkle_root().unwrap();
        assert!(orphan.mine());
        o.send(&Message::Nonblock(orphan));
        if o.poll_once().is_err() {
            dropped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = dropped;
    wait_until("a flood of unconnected blocks gets the sender banned", 10, || b.is_banned(ip));
}

#[test]
fn a_burst_of_connections_cannot_overshoot_the_limits() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 8, max_outbound: 8, max_per_ip: 100 }, handshake_timeout: Duration::from_secs(30), ..config() };
    let a = start(da.path(), &[], cfg);
    let addr = a.local_addr().unwrap();
    let mut held = Vec::new();
    for _ in 0..500 {
        if let Ok(s) = TcpStream::connect(addr) {
            held.push(s); // never handshake, never read: pure pressure
        }
        assert!(a.inbound_connections() <= 8, "slots must be reserved before any thread starts");
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(a.inbound_connections() <= 8);
    // On a slow machine the loop outlasts the handshake grace, and the node rightly drops
    // sockets stuck in their handshake for newcomers: each of those is one more accepted.
    let (accepted, evicted) = (a.accepted_connections(), a.evicted_connections());
    assert!(accepted <= 8 + evicted, "accepted {accepted} of 500 with {evicted} evicted");
}

#[test]
fn a_full_node_makes_room_for_a_newcomer_by_dropping_an_inbound_peer() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 3, max_outbound: 8, max_per_ip: 100 }, ..config() };
    let a = start(da.path(), &[], cfg);
    let addr = a.local_addr().unwrap();
    let mut old: Vec<Raw> = (0..3).map(|_| Raw::connect(addr)).collect();
    for (i, c) in old.iter_mut().enumerate() {
        c.handshake(30 + i as u64);
    }
    wait_until("three inbound peers", 5, || a.peer_count() == 3);
    let mut fresh = Raw::connect(addr);
    fresh.handshake(40);
    fresh.send(&Message::Ping(7));
    assert!(matches!(fresh.recv(3), Ok(Some(Message::Pong(7)))), "the newcomer is served");
    wait_until("one old peer dropped", 5, || a.evicted_connections() == 1);
    assert!(a.inbound_connections() <= 3, "the limit still holds: {}", a.inbound_connections());
    let mut dropped = 0;
    for c in old.iter_mut() {
        c.send(&Message::Ping(1));
        if c.recv(1).is_err() {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 1, "exactly one veteran was dropped");
}

#[test]
fn silent_sockets_holding_every_slot_are_dropped_for_an_honest_newcomer() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 3, max_outbound: 8, max_per_ip: 100 }, handshake_timeout: Duration::from_secs(30), ..config() };
    let a = start(da.path(), &[], cfg);
    let addr = a.local_addr().unwrap();
    let silent: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
    wait_until("the silent sockets hold all slots", 5, || a.inbound_connections() == 3);
    std::thread::sleep(Duration::from_millis(1_300)); // past the handshake grace
    let mut honest = Raw::connect(addr);
    honest.handshake(90);
    honest.send(&Message::Ping(5));
    assert!(matches!(honest.recv(3), Ok(Some(Message::Pong(5)))), "an honest newcomer gets in although the node was full of silent sockets");
    assert_eq!(a.evicted_connections(), 1);
    drop(silent);
}

#[test]
fn an_address_at_its_own_cap_cannot_evict_honest_peers() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 3, max_outbound: 8, max_per_ip: 3 }, ..config() };
    let a = start(da.path(), &[], cfg);
    let addr = a.local_addr().unwrap();
    let mut old: Vec<Raw> = (0..3).map(|_| Raw::connect(addr)).collect();
    for (i, c) in old.iter_mut().enumerate() {
        c.handshake(60 + i as u64);
    }
    wait_until("three inbound peers", 5, || a.peer_count() == 3);
    // Everything here comes from one address that is already at its cap AND the node is full.
    for _ in 0..20 {
        assert!(Raw::try_connect(addr).is_none());
    }
    assert_eq!(a.evicted_connections(), 0, "refused connections must not cost anyone a slot");
    for c in old.iter_mut() {
        c.send(&Message::Ping(2));
        assert!(matches!(c.recv(3), Ok(Some(Message::Pong(2)))));
    }
}

#[test]
fn handshakes_finishing_while_the_mempool_is_busy_do_not_stall_connected_peers() {
    let da = tempfile::tempdir().unwrap();
    let cfg = NodeConfig { limits: Limits { max_inbound: 32, max_outbound: 8, max_per_ip: 32 }, handshake_timeout: Duration::from_secs(20), ..config() };
    let a = Arc::new(start(da.path(), &[], cfg));
    let addr = a.local_addr().unwrap();
    let mut early = Raw::connect(addr);
    early.handshake(70);
    early.send(&Message::Ping(8)); // answered only once the node has processed our verack
    assert!(matches!(early.recv(3), Ok(Some(Message::Pong(8)))));
    let hold = {
        let a = a.clone();
        std::thread::spawn(move || a.with_mempool(|_| std::thread::sleep(Duration::from_secs(2))))
    };
    std::thread::sleep(Duration::from_millis(200)); // the lock is held now
    let joiners: Vec<_> = (0..12u64)
        .map(|i| {
            std::thread::spawn(move || {
                let mut c = Raw::connect(addr);
                c.handshake(80 + i);
                c
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let t = Instant::now();
    early.send(&Message::Ping(9));
    assert!(matches!(early.recv(1), Ok(Some(Message::Pong(9)))), "a connected peer is answered while others finish their handshake behind a busy mempool");
    assert!(t.elapsed() < Duration::from_secs(1));
    hold.join().unwrap();
    for j in joiners {
        j.join().unwrap();
    }
}

// ───────────── package relay ─────────────

fn spend_out(parent: &Transaction, from: &Keypair, to: &Keypair, fee: u64) -> Transaction {
    let fee = fee * FEE_SCALE;
    let val = parent.outputs[0].value;
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: parent.txid(), vout: 0 }, from.public())],
        outputs: vec![TxOut { value: val - fee, lock: lock(to) }],
        memo: vec![],
        lock_time: 0,
    };
    tx.sign_input(0, from, params().chain_id, &[val]);
    tx
}

#[test]
fn a_below_floor_parent_and_its_paying_child_get_in_whichever_order_they_arrive() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    for order in ["parent first", "child first"] {
        let da = tempfile::tempdir().unwrap();
        let a = start(da.path(), &blocks, config());
        let parent = spend_cb(&blocks[0], &key(2), 0); // below the floor on its own
        assert!(MempoolConfig::for_params(&params()).min_fee_per_kb > 0);
        let child = spend_out(&parent, &key(2), &key(3), 50_000);
        let mut r = Raw::connect(a.local_addr().unwrap());
        r.handshake(71);
        if order == "parent first" {
            r.send(&Message::Tx(parent.clone()));
            r.send(&Message::Tx(child.clone()));
        } else {
            r.send(&Message::Tx(child.clone()));
            r.send(&Message::Tx(parent.clone()));
        }
        wait_until(order, 10, || a.with_mempool(|m| m.contains(&parent.txid()) && m.contains(&child.txid())));
        assert_eq!(a.orphan_count(), 0, "{order}: nothing is left waiting");
        a.with_mempool(|m| m.check_consistency().unwrap());
        assert!(!a.is_banned("127.0.0.1".parse().unwrap()), "{order}: refusing a low fee is not misbehaviour");
    }
}

#[test]
fn the_orphan_pool_is_bounded_and_orphans_cost_the_sender_nothing() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(72);
    for i in 0..150u64 {
        let mut tx = spend_cb(&blocks[0], &key(2), 1_000);
        tx.inputs[0].prevout = OutPoint { txid: [(i % 250) as u8 + 1; 32], vout: i as u32 };
        tx.sign_input(0, &key(1), params().chain_id, &[blocks[0].txs[0].outputs[0].value]);
        r.send(&Message::Tx(tx));
    }
    std::thread::sleep(Duration::from_millis(800));
    assert!(a.orphan_count() <= 100, "{} orphans kept", a.orphan_count());
    assert!(a.orphan_count() > 0);
    assert!(!a.is_banned("127.0.0.1".parse().unwrap()), "missing parents are not the sender's fault");
}

// ───────────── the channel is encrypted ─────────────

#[test]
fn a_peer_that_does_not_encrypt_is_turned_away_and_the_wire_shows_no_protocol_data() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &blocks, config());
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    // A client that speaks the plain protocol (as a node without encryption would).
    let mut plain = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    plain.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let _ = plain.write_all(&encode_frame(params().magic, &Raw::version(5)));
    let mut buf = [0u8; 256];
    let mut closed = false;
    for _ in 0..30 {
        match plain.read(&mut buf) {
            Ok(0) => {
                closed = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                closed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(closed, "a node that does not encrypt gets no protocol from us");
    assert!(!a.is_banned(ip), "not speaking Noise is a mismatch, not an attack");

    // Put a recording relay between two real nodes and look at what crosses the wire.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let target = a.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap = captured.clone();
    std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let server = TcpStream::connect(target).unwrap();
        for (mut from, mut to) in [(client.try_clone().unwrap(), server.try_clone().unwrap()), (server, client)] {
            let cap = cap.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = from.read(&mut buf) {
                    if n == 0 || to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    cap.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
    });
    let b = start(db.path(), &[], NodeConfig { listen: None, connect: vec![relay_addr], ..config() });
    wait_until("B syncs through the relay", 20, || height(&b) == 12);
    let wire = captured.lock().unwrap().clone();
    assert!(wire.len() > 3_000, "a real exchange crossed the relay ({} bytes)", wire.len());
    let genesis_hash = genesis_block().header.hash();
    assert!(!wire.windows(4).any(|w| w == params().magic), "the network magic never appears in the clear");
    assert!(!wire.windows(32).any(|w| w == genesis_hash), "nor does the genesis hash");
    assert!(!wire.windows(7).any(|w| w == b"version" || w == b"getdata"), "nor any command name");
}

#[test]
fn a_record_tampered_with_inside_the_channel_drops_the_peer() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], config());
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(81);
    // Bytes that are not a valid record: the next read fails authentication.
    let _ = r.w.send_unencrypted(&[0x00, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]);
    assert!(r.is_dropped(5), "a forged record ends the session");
}

// ───────────── peer discovery and the address book ─────────────

use nothings_chain::net::addrman::{AddrManConfig, NetAddr};

fn local_book() -> AddrManConfig {
    // Every test address is 127.0.0.1 from the same source, and Bitcoin's layout puts all of
    // them in one bucket of 64 slots: two or three of them collide a few percent of the time,
    // and a node that silently lost an address waits for a peer it cannot reach. Here one
    // source still fills at most 4096 slots, but they are all in one roomy bucket.
    AddrManConfig { allow_local: true, new_buckets: 16, tried_buckets: 16, bucket_size: 4096, new_buckets_per_source_group: 1, ..AddrManConfig::default() }
}

fn disc(cfg: NodeConfig) -> NodeConfig {
    NodeConfig { addrman: local_book(), manage_interval: Duration::from_millis(200), reconnect_every: Duration::from_millis(300), ..cfg }
}

fn public(i: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(45 + (i % 100) as u8, (i / 100 % 250) as u8, (i % 250) as u8, 9)), 8333)
}

#[test]
fn a_fresh_node_with_one_seed_finds_the_rest_of_the_network() {
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let a_addr = a.local_addr().unwrap();
    a.set_advertise(Some(a_addr));
    // B knows A (manual connection) and A announces itself to B.
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, connect: vec![a_addr], ..config() }));
    let b_addr = b.local_addr().unwrap();
    wait_until("A and B connected", 10, || a.peer_count() == 1 && b.peer_count() == 1);
    // C is told about B only. Through B's answer to `getaddr` it must find A and dial it too.
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, seeds: vec![b_addr], target_outbound: 2, ..config() }));
    wait_until("C is connected to both B and A", 20, || c.outbound_count() == 2);
    assert!(c.known_addresses().contains(&a_addr), "A is in C's address book");
    assert!(c.is_tried(&a_addr) && c.is_tried(&b_addr), "both made it into `tried` by a real handshake");
}

/// Nobody is told an address to advertise: a node that dials out with a listening port is
/// learned by the node it reaches, passed on, and taken over when the first peer goes away.
#[test]
fn a_node_whose_only_peer_leaves_finds_another_by_itself() {
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let a_addr = a.local_addr().unwrap();
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, connect: vec![a_addr], ..config() }));
    let b_addr = b.local_addr().unwrap();
    wait_until("A learned where B listens", 10, || a.known_addresses().contains(&b_addr));
    // C knows only A, and does not listen (a wallet at home behind a router, say).
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, seeds: vec![a_addr], target_outbound: 2, ..config() }));
    wait_until("C learned B through A", 20, || c.known_addresses().contains(&b_addr));
    wait_until("C is connected to B as well", 20, || c.peers().iter().any(|(p, _, _)| *p == b_addr));
    a.shutdown();
    wait_until("C kept a peer after A left", 20, || c.peers().iter().any(|(p, _, _)| *p == b_addr) && c.peer_count() >= 1);
}

#[test]
fn a_listening_port_learned_from_a_peer_without_one_is_not_invented() {
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], target_outbound: 0, ..config() }));
    wait_until("connected", 10, || a.peer_count() == 1);
    std::thread::sleep(Duration::from_millis(500));
    assert!(a.known_addresses().is_empty(), "a peer that accepts no connections is not put in the book");
    drop(c);
}

#[test]
fn the_address_book_and_anchors_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let peers = dir.path().join("peers.dat");
    let book: Vec<SocketAddr> = (0..30).map(public).collect();
    {
        let n = start(dir.path().join("chain").as_path(), &[], disc(NodeConfig { peers_file: Some(peers.clone()), target_outbound: 0, ..config() }));
        n.add_addresses(&book);
        n.save_peers();
    }
    let again = start(dir.path().join("chain2").as_path(), &[], disc(NodeConfig { peers_file: Some(peers.clone()), target_outbound: 0, ..config() }));
    let known = again.known_addresses();
    assert!(book.iter().filter(|a| known.contains(a)).count() >= 25, "{} of 30 came back", book.iter().filter(|a| known.contains(a)).count());
    drop(again);

    // Anchors: the outbound peers we had are redialled first, even with an empty book.
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let b_addr = b.local_addr().unwrap();
    let anchors_dir = tempfile::tempdir().unwrap();
    let peers2 = anchors_dir.path().join("peers.dat");
    {
        let a = start(dc.path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers2.clone()), connect: vec![b_addr], target_outbound: 0, ..config() }));
        wait_until("connected", 10, || a.outbound_count() == 1);
    } // dropped: shuts down, saving the book and the anchors
    assert!(peers2.with_extension("anchors").exists(), "anchors written at shutdown");
    std::fs::remove_file(&peers2).unwrap(); // lose the whole address book, keep only the anchors
    let dc2 = tempfile::tempdir().unwrap();
    let a2 = start(dc2.path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers2), target_outbound: 1, ..config() }));
    wait_until("the anchor is redialled", 15, || a2.outbound_count() == 1);
}

#[test]
fn getaddr_is_answered_once_and_only_to_peers_that_dialled_us() {
    use std::net::TcpListener;
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let book: Vec<SocketAddr> = (0..40).map(public).collect();
    a.add_addresses(&book);
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(91);
    r.send(&Message::GetAddr);
    r.send(&Message::GetAddr); // the second must be ignored
    let mut replies = 0;
    let mut got = 0;
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        if let Ok(Some(Message::Addr(l))) = r.recv(1) {
            replies += 1;
            got = l.len();
        }
    }
    assert_eq!(replies, 1, "one answer per connection");
    assert!((10..=1_000).contains(&got));

    // A node never answers getaddr from a peer it dialled itself.
    let db = tempfile::tempdir().unwrap();
    let b = start(db.path(), &[], disc(NodeConfig { listen: None, target_outbound: 0, ..config() }));
    b.add_addresses(&book);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    b.connect(listener.local_addr().unwrap());
    let (s, _) = listener.accept().unwrap();
    let mut fake = Raw::over(s, false);
    fake.handshake(92);
    fake.send(&Message::GetAddr);
    let mut answered = false;
    let end = Instant::now() + Duration::from_millis(1_500);
    while Instant::now() < end {
        if let Ok(Some(Message::Addr(_))) = fake.recv(1) {
            answered = true;
        }
    }
    assert!(!answered, "getaddr from a peer we dialled is not answered");
}

#[test]
fn flooding_addresses_is_rate_limited_banned_and_cannot_fill_the_book() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let mut r = Raw::connect(a.local_addr().unwrap());
    r.handshake(93);
    let mut dropped = false;
    for batch in 0..30u32 {
        let list: Vec<NetAddr> = (0..1_000u32).map(|i| NetAddr { addr: public(batch * 1_000 + i), time: NOW }).collect();
        r.send(&Message::Addr(list));
        if r.poll_once().is_err() {
            dropped = true;
            break;
        }
    }
    wait_until("the flooder is banned", 10, || a.is_banned("127.0.0.1".parse().unwrap()) || dropped);
    // However many it announced, one source group fills only a few percent of the table.
    assert!(a.known_addresses().len() <= 4_096, "{} addresses stored", a.known_addresses().len());
}

#[test]
fn a_node_never_adds_its_own_address_to_its_book() {
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let me = a.local_addr().unwrap();
    a.set_advertise(Some(me));
    let mut r = Raw::connect(me);
    r.handshake(94);
    r.send(&Message::Addr(vec![NetAddr { addr: me, time: NOW }, NetAddr { addr: public(1), time: NOW }]));
    wait_until("the other address is learned", 5, || a.known_addresses().contains(&public(1)));
    assert!(!a.known_addresses().contains(&me), "we never try to dial ourselves");
}

// ───────────── identity and pinning ─────────────

/// An active man in the middle: a responder towards the dialler, an initiator towards
/// the real node, each with its own identity, relaying plaintext between the two.
fn mitm_relay(target: SocketAddr) -> (SocketAddr, [u8; 32]) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let id = Identity::generate();
    let key = id.public;
    std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let Ok(facing_client) = establish(client, false, &id, params().magic, Duration::from_secs(5)) else { return };
        let Ok(server_stream) = TcpStream::connect(target) else { return };
        let Ok(facing_server) = establish(server_stream, true, &Identity::generate(), params().magic, Duration::from_secs(5)) else { return };
        facing_client.reader.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        facing_server.reader.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let (mut cr, mut cw) = (facing_client.reader, facing_client.writer);
        let (mut sr, mut sw) = (facing_server.reader, facing_server.writer);
        std::thread::spawn(move || pump(&mut cr, &mut sw));
        pump(&mut sr, &mut cw);
    });
    (addr, key)
}

fn pump(from: &mut SecureReader, to: &mut SecureWriter) {
    use std::io::Read;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.send(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
}

#[test]
fn without_pinning_a_man_in_the_middle_works_and_with_pinning_it_does_not() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let a_id = Identity::generate();
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, NodeConfig { identity: Some(a_id.clone()), ..config() });

    // Unpinned: B syncs happily through the relay, and the key it sees is the relay's, not A's.
    let (relay1, relay1_key) = mitm_relay(a.local_addr().unwrap());
    let db = tempfile::tempdir().unwrap();
    let b = start(db.path(), &[], NodeConfig { listen: None, connect: vec![relay1], ..config() });
    wait_until("B syncs through the attacker", 20, || height(&b) == 12);
    let seen = b.peer_keys();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, relay1_key, "B talks to the relay's identity");
    assert_ne!(seen[0].1, a_id.public, "the real node's key never reached B: encryption alone does not authenticate");

    // Pinned to A's real key: the same attack fails and B learns nothing.
    let (relay2, _) = mitm_relay(a.local_addr().unwrap());
    let dc = tempfile::tempdir().unwrap();
    let c = start(dc.path(), &[], NodeConfig { listen: None, connect: vec![relay2], pins: vec![(relay2, a_id.public)], ..config() });
    std::thread::sleep(Duration::from_millis(2_500));
    assert_eq!(c.peer_count(), 0, "a pinned address that presents another key is refused");
    assert_eq!(height(&c), 0);
    assert!(!c.is_banned("127.0.0.1".parse().unwrap()), "a key mismatch is dropped, not banned");

    // Pinned directly (no attacker): works, and the key is A's.
    let dd = tempfile::tempdir().unwrap();
    let d = start(dd.path(), &[], NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], pins: vec![(a.local_addr().unwrap(), a_id.public)], ..config() });
    wait_until("D syncs directly", 20, || height(&d) == 12);
    assert_eq!(d.peer_keys()[0].1, a_id.public);
}

#[test]
fn the_identity_persists_and_anchors_remember_the_key_they_had() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("identity.key");
    let first = Identity::load_or_create(&file).unwrap();
    let again = Identity::load_or_create(&file).unwrap();
    assert_eq!(first.public, again.public, "the same file gives the same identity");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600, "private key readable by the owner only");
    }
    std::fs::write(dir.path().join("bad.key"), b"short").unwrap();
    assert!(Identity::load_or_create(&dir.path().join("bad.key")).is_err(), "a damaged key file is an error, not a silent new identity");

    // An anchor is saved with the key it presented, and pinned to it on the next start.
    let b_id = Identity::generate();
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = start(db.path(), &[], disc(NodeConfig { identity: Some(b_id.clone()), target_outbound: 0, ..config() }));
    let b_addr = b.local_addr().unwrap();
    let peers = dir.path().join("peers.dat");
    {
        let a = start(dc.path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers.clone()), connect: vec![b_addr], target_outbound: 0, ..config() }));
        wait_until("connected", 10, || a.outbound_count() == 1);
    }
    let dc2 = tempfile::tempdir().unwrap();
    let a2 = start(dc2.path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers), target_outbound: 0, ..config() }));
    assert_eq!(a2.pinned_key(&b_addr), Some(b_id.public), "the anchor is pinned to the key B presented last time");
}

// ───────────── eclipse defences: DNS seeds, feelers, stale tip ─────────────

#[test]
fn an_empty_book_is_filled_from_dns_seeds() {
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let port = a.local_addr().unwrap().port();
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, target_outbound: 1, dns_seeds: vec![format!("localhost:{port}")], ..config() }));
    wait_until("C found A through the name server and connected", 15, || c.outbound_count() == 1);
}

#[test]
fn a_feeler_proves_an_address_without_using_an_outbound_slot() {
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, target_outbound: 1, feeler_every: Duration::from_millis(300), ..config() }));
    c.add_addresses(&[a_addr, b_addr]);
    wait_until("one outbound peer", 10, || c.outbound_count() == 1);
    wait_until("a feeler finished a handshake with the other address", 15, || c.feelers_completed() >= 1);
    wait_until("both addresses are now tried", 5, || c.is_tried(&a_addr) && c.is_tried(&b_addr));
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(c.outbound_count(), 1, "the feeler used no outbound slot and left no connection behind");
    assert_eq!(a.peer_count() + b.peer_count(), 1);
}

#[test]
fn a_node_that_was_only_told_whom_to_connect_to_never_dials_anyone_else() {
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, target_outbound: 0, feeler_every: Duration::from_millis(100), connect: vec![a.local_addr().unwrap()], ..config() }));
    c.add_addresses(&[b.local_addr().unwrap()]);
    std::thread::sleep(Duration::from_millis(1_500));
    assert_eq!(b.accepted_connections(), 0, "no feeler without outbound management");
    assert_eq!(c.feelers_completed(), 0);
}

#[test]
fn the_stale_tip_rule_also_works_on_the_real_clock() {
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    // On a busy CI machine running every test at once a handshake can take longer than the
    // 3 s the other tests allow; this test is about the clock, not about slow handshakes.
    let slow_ok = || NodeConfig { handshake_timeout: Duration::from_secs(20), ..config() };
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..slow_ok() }));
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..slow_ok() }));
    let real = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let started = Instant::now();
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, target_outbound: 1, stale_tip_after: Duration::from_secs(3), clock: Arc::new(real), ..slow_ok() }));
    c.add_addresses(&[a.local_addr().unwrap(), b.local_addr().unwrap()]);
    wait_until("one outbound peer", 30, || c.outbound_count() == 1);
    // Less than 3 whole seconds have passed 2 s after the start, whatever the second
    // boundaries: no extra peer yet. (If the first connection itself took that long, there
    // is nothing left to check here.)
    if let Some(rest) = Duration::from_millis(2_000).checked_sub(started.elapsed()) {
        std::thread::sleep(rest);
        assert_eq!(c.outbound_count(), 1, "not stale yet");
    }
    wait_until("after 3 real seconds without a new tip an extra peer is tried", 45, || c.outbound_count() == 2);
}

#[test]
fn a_stale_tip_brings_an_extra_outbound_peer_and_a_fresh_one_sends_it_away_again() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let (da, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let clock = Arc::new(AtomicU64::new(NOW));
    let c = {
        let clk = clock.clone();
        start(dc.path(), &[], disc(NodeConfig { listen: None, target_outbound: 1, stale_tip_after: Duration::from_secs(1000), clock: Arc::new(move || clk.load(Ordering::Relaxed)), ..config() }))
    };
    c.add_addresses(&[a.local_addr().unwrap(), b.local_addr().unwrap()]);
    wait_until("one outbound peer", 10, || c.outbound_count() == 1);
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(c.outbound_count(), 1, "a fresh tip needs no extra peer");
    clock.store(NOW + 5_000, Ordering::Relaxed); // the tip has not moved for a long time
    wait_until("an extra outbound peer is tried", 10, || c.outbound_count() == 2);
    // The tip moves again (a real nonblock): the extra connection is no longer needed.
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 1, 0);
    clock.store(blocks[0].header.time + 1, Ordering::Relaxed);
    c.submit_nonblock(&blocks[0]).unwrap();
    wait_until("the least useful outbound peer is let go", 10, || c.outbound_count() == 1);
    assert_eq!(c.rotated_outbound(), 1);
}

// ───────────── what Bitcoin Core does too: outside address, nonblocks-only peers ─────────────

fn version_with(nonce: u64, relay: bool, seen_ip: Option<IpAddr>) -> Message {
    Message::Version(VersionMsg {
        protocol: PROTOCOL_VERSION,
        services: 0,
        time: NOW,
        nonce,
        genesis: genesis_block().header.hash(),
        height: 0,
        listen_port: 0,
        relay,
        seen_ip,
        user_agent: "raw".into(),
    })
}

/// A node at home learns its outside address from the peers it dials, announces it once two
/// of them (from different addresses) agree, and switches when they report a new one.
#[test]
fn the_outside_address_is_learned_from_the_peers_we_dial() {
    use std::net::TcpListener;
    // The peers need different addresses. Linux and Windows answer on all of 127.0.0.0/8;
    // macOS has only 127.0.0.1 unless an alias is added, so the test cannot run there.
    if TcpListener::bind(("127.0.0.2", 0)).is_err() {
        eprintln!("skipped: 127.0.0.2 is not available on this machine");
        return;
    }
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let port = a.local_addr().unwrap().port();
    let outside: IpAddr = "198.51.100.7".parse().unwrap();
    let dial = |ip: &str, nonce: u64, seen: IpAddr| {
        let l = TcpListener::bind((ip, 0)).unwrap();
        a.connect(l.local_addr().unwrap());
        let (s, _) = l.accept().unwrap();
        let mut r = Raw::over(s, false);
        r.handshake_with(version_with(nonce, true, Some(seen)));
        r
    };
    // Someone who dials US cannot set our address, however many times it tries.
    let mut liar = Raw::connect(a.local_addr().unwrap());
    liar.handshake_with(version_with(301, true, Some("203.0.113.66".parse().unwrap())));
    let _one = dial("127.0.0.1", 302, outside);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(a.advertised(), None, "one peer is not enough");
    let _two = dial("127.0.0.2", 303, outside);
    wait_until("the agreed address is announced", 10, || a.advertised() == Some(SocketAddr::new(outside, port)));

    // The provider hands out a new address: the old connections break, new ones report it.
    drop((_one, _two));
    wait_until("old peers gone", 10, || a.outbound_count() == 0);
    let moved: IpAddr = "198.51.100.99".parse().unwrap();
    let _three = dial("127.0.0.3", 304, moved);
    let _four = dial("127.0.0.4", 305, moved);
    wait_until("the new address is announced", 10, || a.advertised() == Some(SocketAddr::new(moved, port)));

    // An address the operator set by hand is never replaced.
    let fixed: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    a.set_advertise(Some(fixed));
    let _five = dial("127.0.0.5", 306, outside);
    let _six = dial("127.0.0.6", 307, outside);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(a.advertised(), Some(fixed));
}

/// A peer that asks for nonblocks only gets no transactions and no addresses.
#[test]
fn a_nonblocks_only_connection_carries_no_transactions_or_addresses() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let da = tempfile::tempdir().unwrap();
    let a = start(da.path(), &blocks, disc(NodeConfig { target_outbound: 0, ..config() }));
    a.add_addresses(&(0..40).map(public).collect::<Vec<_>>());
    let tx = spend_cb(&blocks[0], &key(2), 2_000);
    a.submit_tx(tx.clone()).unwrap();

    let mut quiet = Raw::connect(a.local_addr().unwrap());
    quiet.handshake_with(version_with(401, false, None));
    quiet.send(&Message::GetAddr);
    let mut full = Raw::connect(a.local_addr().unwrap());
    full.handshake_with(version_with(402, true, None));
    let (mut tx_inv, mut addrs) = (false, false);
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        match quiet.recv(1) {
            Ok(Some(Message::Inv(items))) if items.iter().any(|i| i.kind == InvKind::Tx) => tx_inv = true,
            Ok(Some(Message::Addr(_))) => addrs = true,
            _ => {}
        }
    }
    assert!(!tx_inv && !addrs, "nothing but nonblocks on that connection");
    // The ordinary peer is told about the transaction as usual.
    let mut told = false;
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end && !told {
        if let Ok(Some(Message::Inv(items))) = full.recv(1) {
            told = items.iter().any(|i| i.kind == InvKind::Tx && i.hash == tx.txid());
        }
    }
    assert!(told);
}

/// A node that finds its own peers keeps two nonblocks-only connections on top of the
/// ordinary ones, and those are what it saves as anchors.
#[test]
fn a_node_keeps_nonblocks_only_peers_and_saves_them_as_anchors() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let others: Vec<Node> = (0..3).map(|i| start(dirs[i].path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }))).collect();
    let book: Vec<SocketAddr> = others.iter().map(|n| n.local_addr().unwrap()).collect();
    let peers = dirs[3].path().join("peers.dat");
    let a = start(
        dirs[3].path().join("chain").as_path(),
        &[],
        disc(NodeConfig { listen: None, seeds: book.clone(), peers_file: Some(peers.clone()), target_outbound: 1, block_relay_outbound: 2, feeler_every: Duration::ZERO, ..config() }),
    );
    wait_until("one ordinary and two nonblocks-only peers", 20, || a.outbound_count() == 3 && a.block_relay_peers() == 2);
    a.save_peers();
    let anchors = std::fs::read(peers.with_extension("anchors")).unwrap();
    assert!(!anchors.is_empty());
}

/// With a single address known, a node makes it an ordinary peer, never a nonblocks-only one
/// (it would then hear of no transaction), also when that address is a saved anchor.
#[test]
fn the_only_peer_a_node_can_reach_carries_transactions() {
    // Which address is tried first is random: repeat so a wrong order would show up.
    for _ in 0..3 {
        only_peer_round();
    }
}

fn only_peer_round() {
    let (dx, da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let a_addr = a.local_addr().unwrap();
    // Last run, the node's outbound peer was X: X is saved as its anchor. Then X goes away.
    let peers = dc.path().join("peers.dat");
    let x_addr = {
        let x = start(dx.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
        let x_addr = x.local_addr().unwrap();
        let c0 = start(dc.path().join("c0").as_path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers.clone()), connect: vec![x_addr], target_outbound: 0, ..config() }));
        wait_until("connected to X", 10, || c0.outbound_count() == 1);
        drop(c0); // saves X as the anchor
        x_addr
    };
    // Now it knows X (gone) and A (the only node left).
    let c =
        start(dc.path().join("c1").as_path(), &[], disc(NodeConfig { listen: None, peers_file: Some(peers), seeds: vec![a_addr, x_addr], target_outbound: 8, block_relay_outbound: 2, ..config() }));
    wait_until("connected", 20, || c.outbound_count() == 1);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(c.block_relay_peers(), 0, "the one peer left is an ordinary one");
    assert_eq!(c.outbound_count(), 1);
}

/// When every ordinary peer has gone and only a nonblocks-only one is left, the node turns that
/// one into an ordinary peer after a while (else it would hear of no transaction again).
#[test]
fn a_node_left_with_a_nonblocks_only_peer_makes_it_an_ordinary_one() {
    let (df, db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let f = start(df.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let b = start(db.path(), &[], disc(NodeConfig { target_outbound: 0, ..config() }));
    let c = start(dc.path(), &[], disc(NodeConfig { listen: None, seeds: vec![f.local_addr().unwrap(), b.local_addr().unwrap()], target_outbound: 1, block_relay_outbound: 1, ..config() }));
    wait_until("one ordinary and one nonblocks-only peer", 20, || c.outbound_count() == 2 && c.block_relay_peers() == 1);
    // Shut down whichever of the two is the ordinary peer.
    let ordinary_is_f = !c.block_relay_addresses().contains(&f.local_addr().unwrap());
    if ordinary_is_f {
        drop(f)
    } else {
        drop(b)
    }
    wait_until("the remaining peer is an ordinary one", 30, || c.outbound_count() == 1 && c.block_relay_peers() == 0);
}

/// The height shown for a peer follows what it has, not only the height it started from:
/// a fresh node that syncs from us is shown at our height once it has caught up, and we see
/// the peer we synced from at its height too.
#[test]
fn the_height_shown_for_a_peer_follows_it_as_it_syncs() {
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 12, 0);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start(da.path(), &blocks, config());
    let b = start(db.path(), &[], NodeConfig { listen: None, connect: vec![a.local_addr().unwrap()], ..config() });
    wait_until("B syncs", 20, || height(&b) == 12);
    wait_until("A shows B at 12", 10, || a.peers().iter().any(|(_, h, inbound)| *inbound && *h == 12));
    assert!(b.peers().iter().any(|(_, h, inbound)| !inbound && *h == 12), "B shows A at 12");
}

#[test]
fn the_miner_mines_on_when_the_mempool_is_out_of_step_with_the_chain() {
    // Found in the 2026-12 audit: a template that failed its dry run was rebuilt
    // unchanged forever, so one bad mempool entry stopped mining for good.
    let mut gen_chain = memory_chain();
    let blocks = generate(&mut gen_chain, 20, 0);
    let da = tempfile::tempdir().unwrap();
    let node = start(da.path(), &blocks, NodeConfig { listen: None, ..config() });
    let waiting = spend_cb(&blocks[0], &key(2), 1000);
    node.submit_tx(waiting.clone()).unwrap();
    // A nonblock spending the same coin elsewhere reaches the chain behind the mempool's back.
    let rival = spend_cb(&blocks[0], &key(3), 2000);
    let fees = 2000 * FEE_SCALE;
    let nb = node.with_chain(|pc| mine_on(pc.chain(), pc.chain().tip_hash(), pc.chain().height() + 1, 0, vec![rival], fees));
    node.with_chain(|pc| pc.accept_nonblock(&nb, NOW)).unwrap();
    assert!(node.with_mempool(|m| m.contains(&waiting.txid())), "the mempool has not heard of it");

    let candidate = nothings_chain::miner::build_candidate(&node, lock(&key(1)), b"test", 0, NOW).expect("a nonblock to mine");
    assert_eq!(candidate.txs.len(), 1, "only the coinbase while the mempool is re-checked");
    assert!(!node.with_mempool(|m| m.contains(&waiting.txid())), "the stale payment was dropped");
    node.shutdown();
}
