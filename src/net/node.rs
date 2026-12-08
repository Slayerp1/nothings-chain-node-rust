//! The network node: accepts and makes TCP connections, speaks the wire
//! protocol, keeps the chain and the mempool in step with its peers, and
//! protects itself from abusive ones.
//!
//! Built on tokio: every connection is an async task (a reader loop plus a writer task),
//! so thousands of peers cost a few kilobytes each and a handful of threads, not a
//! thread each. Cheap messages are handled inline; anything that touches the disk or
//! takes the chain/mempool lock (blocks, transactions, requests for data) runs in
//! `block_in_place`, so network tasks keep moving. Shared state sits behind three
//! locks, always taken in the order chain -> mempool -> peers, and sending is a
//! non-blocking push onto the peer's bounded queue, so no socket write ever happens
//! while the chain or mempool lock is held. Requests for old data are answered from
//! a `ChainReader` and never wait for the chain lock.
//!
//! Sync is headers first: ask for headers from a locator, queue the unknown
//! nonblocks, fetch their bodies a window at a time, and connect them in group
//! commits. Nothing is trusted: every header is checked for links and proof of
//! work, every body goes through full validation, and what a peer proves wrong
//! costs it its connection and a ban.

use super::addrman::{AddrMan, AddrManConfig, Group, NetAddr, group_of};
use super::guard::{BanList, EvictCand, Limits, Misbehavior, Refusal, TokenBucket, admit_inbound, choose_eviction, points};
use super::secure::{AsyncSecureWriter, Identity, establish_async};
use super::wire::{FrameReader, InvItem, InvKind, MAX_ADDRS, MAX_HEADERS, MAX_LOCATOR, Message, PROTOCOL_VERSION, VersionMsg, encode_frame};
use crate::chain::{ChainError, EntryData, Outcome};
use crate::hash::Hash256;
use crate::mempool::{Accepted, Mempool, MempoolError};
use crate::nonblock::Nonblock;
use crate::pow::bits_to_target;
use crate::storage::{AcceptError, ChainReader, PersistentChain};
use crate::tx::Transaction;
use num_bigint::BigUint;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::mpsc;

/// Bodies requested at once from a syncing peer.
const SYNC_WINDOW: usize = 64;
/// Most unknown nonblocks queued from headers before we stop asking for more.
const MAX_WANT: usize = 20_000;
/// Headers kept per peer that passed every check but (so far) lead to too little work to
/// fetch their bodies: three full batches, about 0.6 MB.
const MAX_SEEN_HEADERS: usize = 3 * MAX_HEADERS;
const MAX_KNOWN: usize = 20_000;
/// How many recent bans the node remembers for its operator.
const MAX_BAN_LOG: usize = 64;

/// A peer address the node stopped talking to, and why.
#[derive(Clone, Debug)]
pub struct BanRecord {
    pub ip: IpAddr,
    pub at: u64,
    pub until: u64,
    pub why: &'static str,
}
const MAX_SERVE_PER_GETDATA: usize = 128;
const MAX_MEMPOOL_INV: usize = 1_000;
/// Transactions we have asked one peer for and not yet received.
const MAX_REQUESTED_TX: usize = 1_000;
/// What may wait in one peer's send queue before the peer is considered stuck.
const MAX_QUEUE_BYTES: usize = 32 * 1024 * 1024;
const MAX_QUEUE_MSGS: usize = 1_024;
/// Transactions waiting for a missing parent, and below-floor transactions kept
/// for a child that may pay for them.
const MAX_ORPHANS: usize = 100;
const MAX_LOW_FEE: usize = 100;
const ORPHAN_TTL: Duration = Duration::from_secs(20 * 60);
/// Share of the address book a `getaddr` reply may reveal.
const GETADDR_PERCENT: usize = 23;
const ANCHOR_MAGIC: &[u8; 4] = b"NTHN";
const MAX_ANCHORS: usize = 2;
/// Outbound peers (from different network groups) that must report the same outside address
/// of ours before we announce it.
const MIN_IP_VOTES: usize = 2;

/// Why we dial an address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dial {
    /// A full connection: nonblocks, transactions and addresses.
    Full,
    /// Nonblocks only (see `NodeConfig::block_relay_outbound`).
    BlockOnly,
    /// A quick check that the address answers; hung up right after the handshake.
    Feeler,
}

fn os_rng() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system randomness");
    u64::from_le_bytes(b)
}

pub struct NodeConfig {
    pub listen: Option<SocketAddr>,
    /// Peers to keep trying to connect to.
    pub connect: Vec<SocketAddr>,
    pub limits: Limits,
    pub ban_secs: u64,
    pub handshake_timeout: Duration,
    pub ping_interval: Duration,
    /// Disconnect a peer that has sent nothing for this long.
    pub idle_timeout: Duration,
    pub reconnect_every: Duration,
    /// No new nonblock for this long: assume we may be eclipsed and try one extra outbound peer.
    pub stale_tip_after: Duration,
    /// Every so often, dial one never-tried address just to see it answer, then hang up.
    pub feeler_every: Duration,
    /// Host names that resolve to node addresses (`host:port`), used when the address book runs dry.
    pub dns_seeds: Vec<String>,
    pub dns_retry: Duration,
    /// Async worker threads (network I/O). Thousands of peers need only a few.
    pub worker_threads: usize,
    /// Threads allowed to block on the chain, the mempool or the disk at once.
    pub blocking_threads: usize,
    /// Addresses to start the address book with (the only way in for a fresh node).
    pub seeds: Vec<SocketAddr>,
    /// The address other nodes can reach us at; announced to every peer.
    pub advertise: Option<SocketAddr>,
    /// Where the address book (and, next to it, the anchor peers) are kept between runs.
    pub peers_file: Option<PathBuf>,
    pub addrman: AddrManConfig,
    /// How many outbound connections the node maintains by itself from the address book.
    pub target_outbound: usize,
    /// Extra outbound connections that carry nonblocks only, as in Bitcoin Core: they give
    /// away nothing about where a transaction came from, so they are hard to find and take
    /// over, and they keep the node on the real chain if its other peers are all hostile.
    /// The anchors (redialled first after a restart) are taken from these.
    pub block_relay_outbound: usize,
    /// How often the outbound manager looks at the connections.
    pub manage_interval: Duration,
    /// Per-peer budget of UNSOLICITED addresses: (burst, refill per second).
    pub addr_budget: (f64, f64),
    /// A write that makes no progress for this long means the peer is not reading.
    pub write_timeout: Duration,
    /// A requested nonblock body that has not arrived after this long: the peer is dropped.
    pub request_timeout: Duration,
    /// Per-peer budget of data we SEND in answer to requests: (burst bytes, refill bytes per second).
    pub serve_budget: (f64, f64),
    /// Per-peer budget of messages: (burst, refill per second).
    pub msg_budget: (f64, f64),
    /// Per-peer budget of bytes: (burst, refill per second).
    pub byte_budget: (f64, f64),
    pub user_agent: String,
    /// Peers whose static key we insist on: a dial to this address that ends in a
    /// different key is dropped (without a ban). Anchors are pinned automatically.
    pub pins: Vec<(SocketAddr, [u8; 32])>,
    /// This node's long-term key for the encrypted transport (a fresh one is made when `None`).
    pub identity: Option<Identity>,
    /// Unix time in seconds (injectable for tests).
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl NodeConfig {
    /// Limits for the throwaway test network. Its difficulty starts near zero, so at first a
    /// miner finds hundreds of nonblocks a second and honest peers announce them as fast;
    /// the main network's flood limits would ban them for it. Every other check stays.
    pub fn for_test_network(mut self) -> Self {
        // Test networks live on private addresses (a LAN, Docker): keep and share those.
        self.addrman.allow_local = true;
        self.msg_budget = (100_000.0, 50_000.0);
        self.byte_budget = (1024.0 * 1024.0 * 1024.0, 256.0 * 1024.0 * 1024.0);
        self
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            listen: None,
            connect: Vec::new(),
            limits: Limits { max_inbound: 115, max_outbound: 8, max_per_ip: 4 },
            ban_secs: 24 * 3600,
            handshake_timeout: Duration::from_secs(10),
            ping_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(300),
            reconnect_every: Duration::from_secs(10),
            stale_tip_after: Duration::from_secs(1800),
            feeler_every: Duration::from_secs(120),
            dns_seeds: Vec::new(),
            dns_retry: Duration::from_secs(300),
            worker_threads: std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, 4),
            blocking_threads: 64,
            seeds: Vec::new(),
            advertise: None,
            peers_file: None,
            addrman: AddrManConfig::default(),
            target_outbound: 8,
            block_relay_outbound: 2,
            manage_interval: Duration::from_secs(2),
            addr_budget: (1_000.0, 0.1),
            write_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(120),
            serve_budget: (64.0 * 1024.0 * 1024.0, 8.0 * 1024.0 * 1024.0),
            msg_budget: (400.0, 200.0),
            byte_budget: (16.0 * 1024.0 * 1024.0, 4.0 * 1024.0 * 1024.0),
            user_agent: concat!("nothings/", env!("CARGO_PKG_VERSION")).into(),
            pins: Vec::new(),
            identity: None,
            clock: Arc::new(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())),
        }
    }
}

/// One reserved inbound slot. The registry of these lets a full node also drop a
/// connection that has not finished its handshake (a silent socket costs nothing to
/// drop and everything to keep).
struct Slot {
    ip: IpAddr,
    since: Instant,
    ready: AtomicBool,
    killed: AtomicBool,
    kill: tokio::sync::Notify,
    released: AtomicBool,
}

struct Peer {
    id: u64,
    addr: SocketAddr,
    inbound: bool,
    /// Frames waiting for the writer task. Sending never blocks the caller.
    queue: mpsc::Sender<Vec<u8>>,
    queued_bytes: AtomicUsize,
    ready: AtomicBool,
    /// The best height the peer is known to have: from its version message, then from the
    /// headers it shows us, its `getheaders` requests and the nonblocks it fetches from us.
    height: AtomicU64,
    nonce: AtomicU64,
    /// The other end's static key from the handshake (its identity, unauthenticated unless pinned).
    remote_key: [u8; 32],
    known: Mutex<HashSet<Hash256>>,
    closed: AtomicBool,
    /// Connected at (unix seconds); last new nonblock / transaction it gave us (0 = never).
    since: u64,
    last_block: AtomicU64,
    last_tx: AtomicU64,
    /// The inbound slot this connection holds, released exactly once.
    slot: Option<Arc<Slot>>,
    /// We dialled it for nonblocks only.
    block_only: bool,
    /// Transactions and addresses go both ways (both ends asked for them in the handshake).
    relay: AtomicBool,
}

impl Peer {
    /// Queue a message for this peer; never blocks and never touches the socket.
    /// A peer whose queue overflows is not keeping up (or not reading at all) and is
    /// disconnected, so one slow reader can never stall the node or the other peers.
    fn send(&self, magic: [u8; 4], msg: &Message) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        let frame = encode_frame(magic, msg);
        let len = frame.len();
        if self.queued_bytes.fetch_add(len, Ordering::Relaxed) + len > MAX_QUEUE_BYTES || self.queue.try_send(frame).is_err() {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            self.close();
            return false;
        }
        true
    }

    /// Mark the peer closed; its tasks notice within a tick and drop the socket.
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    fn mark_known(&self, h: Hash256) -> bool {
        let mut k = self.known.lock().expect("known");
        if k.len() >= MAX_KNOWN {
            k.clear();
        }
        k.insert(h)
    }
}

struct Shared {
    cfg: NodeConfig,
    magic: [u8; 4],
    genesis: Hash256,
    identity: Identity,
    /// Easiest target any header may claim.
    pow_limit: BigUint,
    nonce: u64,
    chain: Mutex<PersistentChain>,
    mempool: Mutex<Mempool>,
    reader: ChainReader,
    peers: Mutex<HashMap<u64, Arc<Peer>>>,
    bans: Mutex<BanList>,
    /// The latest bans and why, for the operator (`nothings peers`).
    ban_log: Mutex<VecDeque<BanRecord>>,
    next_id: AtomicU64,
    /// Inbound slots in use, reserved by the accept loop BEFORE a thread exists,
    /// so a burst of connections cannot overshoot the limits.
    inbound_slots: Mutex<(usize, HashMap<IpAddr, usize>)>,
    slot_registry: Mutex<HashMap<u64, Arc<Slot>>>,
    accepted: AtomicU64,
    evicted: AtomicU64,
    /// Unix seconds when the tip last moved (or the node started).
    tip_at: AtomicU64,
    /// Outbound peers dropped after an extra one was tried because the tip was stale.
    rotated: AtomicU64,
    feelers: Mutex<HashSet<SocketAddr>>,
    /// Addresses the operator asked for with `connect`: never rotated away automatically.
    manual: Mutex<HashSet<SocketAddr>>,
    feelers_done: AtomicU64,
    shutdown: AtomicBool,
    /// Set if the storage layer reported a fatal error: the node stops.
    fatal: Mutex<Option<String>>,
    /// Transactions that arrived before their parents, and parents that arrived
    /// below the fee floor: either may be completed later by a package.
    pending_txs: Mutex<PendingTxs>,
    addrman: Mutex<AddrMan>,
    /// Expected static keys of outbound peers, by address.
    pins: Mutex<HashMap<SocketAddr, [u8; 32]>>,
    advertise: Mutex<Option<SocketAddr>>,
    /// The port peers can dial us on (0: we accept none). Sent in the version message.
    listen_port: u16,
    /// Addresses a dial is in progress to.
    dialing: Mutex<HashSet<SocketAddr>>,
    /// The subset of `dialing` that is for a nonblocks-only connection.
    block_dialing: Mutex<HashSet<SocketAddr>>,
    /// The outside address each outbound peer says it sees us at, with who said it.
    ip_votes: Mutex<HashMap<u64, (IpAddr, Vec<u8>)>>,
    /// The operator set the address to announce: never replace it with a discovered one.
    manual_advertise: AtomicBool,
    /// Secret order of network groups for eviction (never sent anywhere, unlike `nonce`).
    evict_key: u64,
}

#[derive(Default)]
struct PendingTxs {
    orphans: VecDeque<(Transaction, Instant)>,
    low_fee: VecDeque<(Transaction, Instant)>,
}

impl Shared {
    fn now(&self) -> u64 {
        (self.cfg.clock)()
    }

    fn height(&self) -> u64 {
        self.reader.best_hash().ok().flatten().and_then(|b| self.reader.entry(&b).ok().flatten()).map_or(0, |e| e.height)
    }

    async fn nap(&self, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end && !self.shutdown.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(25).min(d)).await;
        }
    }

    fn ready_peers(&self) -> Vec<Arc<Peer>> {
        self.peers.lock().expect("peers").values().filter(|p| p.ready.load(Ordering::Relaxed)).cloned().collect()
    }

    /// Tell every ready peer that does not know `item` about it.
    fn announce(&self, item: InvItem, except: Option<u64>) {
        for p in self.ready_peers() {
            let wanted = item.kind == InvKind::Nonblock || p.relay.load(Ordering::Relaxed);
            if Some(p.id) != except && wanted && p.mark_known(item.hash) {
                p.send(self.magic, &Message::Inv(vec![item]));
            }
        }
    }

    /// Peers that take addresses (block-relay-only connections do not).
    fn addr_peers(&self) -> Vec<Arc<Peer>> {
        self.ready_peers().into_iter().filter(|p| p.relay.load(Ordering::Relaxed)).collect()
    }

    /// Record (or, with `None`, forget) what an outbound peer says our address is, then
    /// announce the address enough of them agree on. This is how a node behind a home router
    /// finds its outside address, and finds it again when the provider changes it: the old
    /// connections break, the new ones report the new address.
    fn note_seen_ip(&self, peer: &Peer, ip: Option<IpAddr>) {
        {
            let mut votes = self.ip_votes.lock().expect("ip votes");
            match ip {
                Some(ip) => {
                    // Voters are counted by network group, so one operator with many
                    // addresses in one range counts once. Local test networks have no
                    // groups: there each voter address counts.
                    let group = group_of(&peer.addr);
                    let voter = if group == [0; 5] { format!("{}", peer.addr.ip()).into_bytes() } else { group.to_vec() };
                    votes.insert(peer.id, (ip, voter));
                }
                None => {
                    votes.remove(&peer.id);
                }
            }
        }
        if self.listen_port == 0 || self.manual_advertise.load(Ordering::Relaxed) {
            return;
        }
        let mut by_ip: HashMap<IpAddr, HashSet<Vec<u8>>> = HashMap::new();
        for (ip, voter) in self.ip_votes.lock().expect("ip votes").values() {
            by_ip.entry(*ip).or_default().insert(voter.clone());
        }
        let best = by_ip
            .into_iter()
            .filter(|(ip, voters)| {
                let addr = SocketAddr::new(*ip, self.listen_port);
                voters.len() >= MIN_IP_VOTES && (self.cfg.addrman.allow_local || super::addrman::is_routable(&addr))
            })
            .max_by(|a, b| a.1.len().cmp(&b.1.len()).then(a.0.cmp(&b.0)))
            .map(|(ip, _)| SocketAddr::new(ip, self.listen_port));
        // No agreement (yet): keep what we had, peers come and go.
        let Some(me) = best else { return };
        let changed = {
            let mut cur = self.advertise.lock().expect("advertise");
            let changed = *cur != Some(me);
            *cur = Some(me);
            changed
        };
        if changed {
            let now = self.now();
            for p in self.addr_peers() {
                p.mark_known(addr_hash(&me));
                p.send(self.magic, &Message::Addr(vec![NetAddr { addr: me, time: now }]));
            }
        }
    }

    fn ban(&self, ip: IpAddr, why: &'static str) {
        let (now, until) = (self.now(), self.now() + self.cfg.ban_secs);
        self.bans.lock().expect("bans").ban(ip, until);
        let mut log = self.ban_log.lock().expect("ban log");
        if log.len() >= MAX_BAN_LOG {
            log.pop_front();
        }
        log.push_back(BanRecord { ip, at: now, until, why });
        let doomed: Vec<Arc<Peer>> = self.peers.lock().expect("peers").values().filter(|p| p.addr.ip() == ip).cloned().collect();
        for p in doomed {
            p.close();
        }
    }

    fn fail(&self, why: String) {
        *self.fatal.lock().expect("fatal") = Some(why);
        self.shutdown.store(true, Ordering::Relaxed);
    }

    /// Our locator: tip, tip-1, tip-2, tip-4, ... genesis.
    fn locator(&self) -> Vec<Hash256> {
        let mut out = Vec::new();
        let tip = self.height();
        let (mut h, mut step) = (tip, 1u64);
        loop {
            if let Ok(Some(hash)) = self.reader.hash_at(h) {
                out.push(hash);
            }
            if h == 0 {
                break;
            }
            h = h.saturating_sub(step);
            if out.len() >= 10 {
                step *= 2;
            }
        }
        out
    }

    // ───────────── accepting data, shared by the network and local submission ─────────────

    /// Validate and store `nbs` (a group commit), keep the mempool in step and
    /// announce a new tip. Returns one verdict per nonblock.
    fn process_nonblocks(&self, nbs: &[Nonblock], from: Option<u64>) -> Result<Vec<Result<Outcome, ChainError>>, String> {
        if nbs.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.now();
        let (verdicts, tip) = {
            let mut chain = self.chain.lock().expect("chain");
            let verdicts = match chain.accept_nonblocks(nbs, now) {
                Ok(v) => v,
                Err(e) => return Err(e.to_string()),
            };
            let changes = chain.drain_changes();
            let mut pool = self.mempool.lock().expect("mempool");
            pool.apply_changes(chain.chain(), &changes, now);
            (verdicts, chain.chain().tip_hash())
        };
        if verdicts.iter().any(|v| matches!(v, Ok(Outcome::Extended | Outcome::Reorg { .. }))) {
            self.tip_at.store(self.now(), Ordering::Relaxed);
            self.announce(InvItem { kind: InvKind::Nonblock, hash: tip }, from);
        }
        Ok(verdicts)
    }

    /// Admit a transaction, completing packages when the pieces arrive in any order:
    /// a child whose parent was refused for a too-low fee is tried together with it,
    /// and an orphan is kept until its parent shows up.
    fn process_tx(&self, tx: Transaction, from: Option<u64>) -> Result<Accepted, MempoolError> {
        let result = self.process_tx_inner(tx.clone(), from);
        match &result {
            Ok(acc) => self.retry_dependents(acc.txid, from),
            Err(MempoolError::FeeTooLow { .. }) => {
                self.remember_low_fee(tx.clone());
                self.retry_dependents(tx.txid(), from);
            }
            Err(MempoolError::MissingInput) => {
                // Parents we saw and refused for their fee? Offer parent(s) + this as a package.
                let parents: Vec<Transaction> = {
                    let p = self.pending_txs.lock().expect("pending");
                    let want: HashSet<Hash256> = tx.inputs.iter().map(|i| i.prevout.txid).collect();
                    p.low_fee.iter().filter(|(t, _)| want.contains(&t.txid())).map(|(t, _)| t.clone()).collect()
                };
                if parents.is_empty() {
                    self.remember_orphan(tx);
                } else {
                    let mut pkg = parents;
                    pkg.push(tx);
                    return self.process_package(pkg, from);
                }
            }
            Err(_) => {}
        }
        result
    }

    fn remember_low_fee(&self, tx: Transaction) {
        let mut p = self.pending_txs.lock().expect("pending");
        p.low_fee.retain(|(t, at)| t.txid() != tx.txid() && at.elapsed() < ORPHAN_TTL);
        if p.low_fee.len() >= MAX_LOW_FEE {
            p.low_fee.pop_front();
        }
        p.low_fee.push_back((tx, Instant::now()));
    }

    fn remember_orphan(&self, tx: Transaction) {
        let mut p = self.pending_txs.lock().expect("pending");
        p.orphans.retain(|(t, at)| t.txid() != tx.txid() && at.elapsed() < ORPHAN_TTL);
        if p.orphans.len() >= MAX_ORPHANS {
            p.orphans.pop_front();
        }
        p.orphans.push_back((tx, Instant::now()));
    }

    /// Try the waiting transactions that spend an output of `parent_id`.
    fn retry_dependents(&self, parent_id: Hash256, from: Option<u64>) {
        let waiting: Vec<Transaction> = {
            let mut p = self.pending_txs.lock().expect("pending");
            let (take, keep): (Vec<_>, Vec<_>) = p.orphans.drain(..).partition(|(t, at)| at.elapsed() < ORPHAN_TTL && t.inputs.iter().any(|i| i.prevout.txid == parent_id));
            p.orphans = keep.into_iter().filter(|(_, at)| at.elapsed() < ORPHAN_TTL).collect();
            take.into_iter().map(|(t, _)| t).collect()
        };
        for child in waiting {
            // Either the parent is in the pool now, or it is a below-floor one we remembered.
            let _ = self.process_tx(child, from);
        }
    }

    fn process_package(&self, txs: Vec<Transaction>, from: Option<u64>) -> Result<Accepted, MempoolError> {
        let now = self.now();
        let added = {
            let chain = self.chain.lock().expect("chain");
            let mut pool = self.mempool.lock().expect("mempool");
            pool.accept_package(chain.chain(), txs, now)?
        };
        for a in &added {
            self.announce(InvItem { kind: InvKind::Tx, hash: a.txid }, from);
        }
        added.last().cloned().ok_or(MempoolError::AlreadyKnown)
    }

    fn process_tx_inner(&self, tx: Transaction, from: Option<u64>) -> Result<Accepted, MempoolError> {
        let now = self.now();
        let acc = {
            let chain = self.chain.lock().expect("chain");
            let mut pool = self.mempool.lock().expect("mempool");
            pool.accept(chain.chain(), tx, now)?
        };
        self.announce(InvItem { kind: InvKind::Tx, hash: acc.txid }, from);
        Ok(acc)
    }
}

/// What the connection thread keeps for one peer.
struct Session {
    got_version: bool,
    got_verack: bool,
    score: Misbehavior,
    msgs: TokenBucket,
    bytes: TokenBucket,
    /// Nonblock bodies we asked this peer for.
    requested: HashMap<Hash256, Instant>,
    /// Transactions we asked this peer for.
    requested_tx: HashMap<Hash256, Instant>,
    /// Budget for what we send back in answer to this peer's requests.
    served: TokenBucket,
    /// Part of `pending` arrived without being asked for.
    unsolicited_pending: bool,
    /// We sent `getaddr` and have not had the answer yet.
    awaiting_addr: bool,
    /// We already answered this peer's `getaddr` (once per connection).
    answered_getaddr: bool,
    /// Budget for addresses this peer volunteers.
    addr_budget: TokenBucket,
    /// Unknown nonblocks learned from headers, in chain order.
    want: VecDeque<Hash256>,
    /// Bodies received but not yet connected.
    pending: Vec<Nonblock>,
    /// The last headers batch was full: there may be more.
    more_headers: bool,
    /// Headers from this peer that passed `check_headers` and are not stored, so the next
    /// batch can be checked in context before any body is fetched.
    seen_headers: HashMap<Hash256, EntryData>,
    /// Last header of a chain this peer is showing us that is still too weak to download:
    /// the next `getheaders` continues from it.
    headers_from: Option<Hash256>,
    /// `getheaders` requests we sent and have not had an answer to yet.
    awaiting_headers: u32,
    epoch: Instant,
    last_recv: Instant,
    last_ping: Instant,
    started: Instant,
}

/// A handle to a running node. Cloning is not needed; use `Arc<Node>` to share.
pub struct Node {
    shared: Arc<Shared>,
    local: Option<SocketAddr>,
    handle: Handle,
    rt: Mutex<Option<Runtime>>,
}

impl Node {
    pub fn start(cfg: NodeConfig, chain: PersistentChain, mempool: Mempool) -> std::io::Result<Node> {
        let genesis = chain.chain().hash_at(0).expect("a chain always has a genesis");
        let magic = chain.chain().params.magic;
        let pow_limit = bits_to_target(chain.chain().params.pow_limit_bits).expect("valid pow limit");
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
        let reader = chain.reader();
        let rt =
            tokio::runtime::Builder::new_multi_thread().worker_threads(cfg.worker_threads.max(2)).max_blocking_threads(cfg.blocking_threads.max(4)).enable_all().thread_name("nothings-net").build()?;
        let std_listener: Option<TcpListener> = match cfg.listen {
            Some(a) => {
                // A deep accept queue: a burst of connection attempts must not be reset by the OS.
                let sock = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
                // On Windows SO_REUSEADDR would let another program bind the same port and take
                // our connections; there the default (exclusive) binding is the safe one.
                #[cfg(not(windows))]
                let _ = sock.set_reuseaddr(true);
                sock.bind(a)?;
                let _g = rt.enter();
                Some(sock.listen(4096)?)
            }
            None => None,
        };
        let local = std_listener.as_ref().map(|l| l.local_addr()).transpose()?;
        let listener = std_listener;
        let connect = cfg.connect.clone();
        let cfg_identity = cfg.identity.clone().unwrap_or_else(Identity::generate);
        let now0 = (cfg.clock)();
        let mut addrman =
            cfg.peers_file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| AddrMan::from_bytes(&b, cfg.addrman.clone(), now0).ok()).unwrap_or_else(|| AddrMan::new(cfg.addrman.clone()));
        for seed in &cfg.seeds {
            addrman.add(&[NetAddr { addr: *seed, time: now0 }], seed, now0);
        }
        let advertise = cfg.advertise;
        let anchors = cfg.peers_file.as_ref().map(|p| load_anchors(&anchor_path(p))).unwrap_or_default();
        // Pins: what the operator configured, plus the key each anchor had last time.
        let mut pins: HashMap<SocketAddr, [u8; 32]> = cfg.pins.iter().copied().collect();
        for (a, k) in &anchors {
            pins.entry(*a).or_insert(*k);
        }
        let anchors: Vec<SocketAddr> = anchors.into_iter().map(|(a, _)| a).collect();
        let manage = cfg.target_outbound > 0 || !cfg.dns_seeds.is_empty();
        let shared = Arc::new(Shared {
            cfg,
            magic,
            genesis,
            identity: cfg_identity,
            pow_limit,
            nonce: u64::from_le_bytes(nonce),
            chain: Mutex::new(chain),
            mempool: Mutex::new(mempool),
            reader,
            peers: Mutex::new(HashMap::new()),
            bans: Mutex::new(BanList::default()),
            ban_log: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(1),
            inbound_slots: Mutex::new((0, HashMap::new())),
            slot_registry: Mutex::new(HashMap::new()),
            accepted: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            tip_at: AtomicU64::new(0),
            rotated: AtomicU64::new(0),
            feelers: Mutex::new(HashSet::new()),
            manual: Mutex::new(HashSet::new()),
            feelers_done: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            fatal: Mutex::new(None),
            pending_txs: Mutex::new(PendingTxs::default()),
            addrman: Mutex::new(addrman),
            pins: Mutex::new(pins),
            manual_advertise: AtomicBool::new(advertise.is_some()),
            advertise: Mutex::new(advertise),
            listen_port: local.map_or(0, |a| a.port()),
            dialing: Mutex::new(HashSet::new()),
            block_dialing: Mutex::new(HashSet::new()),
            ip_votes: Mutex::new(HashMap::new()),
            evict_key: os_rng(),
        });
        if let Some(l) = listener {
            rt.spawn(accept_loop(shared.clone(), l));
        }
        if manage {
            rt.spawn(manager_loop(shared.clone(), anchors));
        }
        let node = Node { shared, local, handle: rt.handle().clone(), rt: Mutex::new(Some(rt)) };
        for a in connect {
            node.connect(a);
        }
        Ok(node)
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    /// Keep an outbound connection to `addr` (reconnecting after a drop).
    pub fn connect(&self, addr: SocketAddr) {
        self.shared.manual.lock().expect("manual").insert(addr);
        self.handle.spawn(outbound_loop(self.shared.clone(), addr));
    }

    /// Every address in the address book.
    pub fn known_addresses(&self) -> Vec<SocketAddr> {
        self.shared.addrman.lock().expect("addrman").addresses()
    }

    /// Add addresses by hand (each is its own source).
    pub fn add_addresses(&self, list: &[SocketAddr]) {
        let now = self.shared.now();
        let mut book = self.shared.addrman.lock().expect("addrman");
        for a in list {
            book.add(&[NetAddr { addr: *a, time: now }], a, now);
        }
    }

    /// Is `addr` in the `tried` table (we completed a handshake with it)?
    pub fn is_tried(&self, addr: &SocketAddr) -> bool {
        self.shared.addrman.lock().expect("addrman").is_tried(addr)
    }

    /// Change the address announced to peers (known only after the listener is bound).
    pub fn set_advertise(&self, addr: Option<SocketAddr>) {
        self.shared.manual_advertise.store(addr.is_some(), Ordering::Relaxed);
        *self.shared.advertise.lock().expect("advertise") = addr;
    }

    /// The address announced to peers: set by the operator, or learned from what outbound
    /// peers see (only when the node accepts peers).
    pub fn advertised(&self) -> Option<SocketAddr> {
        *self.shared.advertise.lock().expect("advertise")
    }

    /// Outbound connections that carry nonblocks only.
    pub fn block_relay_peers(&self) -> usize {
        self.shared.ready_peers().iter().filter(|p| p.block_only).count()
    }

    /// The addresses of those connections.
    pub fn block_relay_addresses(&self) -> Vec<SocketAddr> {
        self.shared.ready_peers().iter().filter(|p| p.block_only).map(|p| p.addr).collect()
    }

    /// Insist that `addr` presents `key` when we dial it.
    pub fn pin(&self, addr: SocketAddr, key: [u8; 32]) {
        self.shared.pins.lock().expect("pins").insert(addr, key);
    }

    /// The key we insist on for `addr`, if any (configured, or an anchor's key from the last run).
    pub fn pinned_key(&self, addr: &SocketAddr) -> Option<[u8; 32]> {
        self.shared.pins.lock().expect("pins").get(addr).copied()
    }

    /// `(address, static key)` of each ready peer.
    pub fn peer_keys(&self) -> Vec<(SocketAddr, [u8; 32])> {
        self.shared.ready_peers().iter().map(|p| (p.addr, p.remote_key)).collect()
    }

    /// Outbound connections that finished the handshake.
    pub fn outbound_count(&self) -> usize {
        self.shared.ready_peers().iter().filter(|p| !p.inbound).count()
    }

    /// Write the address book and anchors now (also done at shutdown and every minute).
    pub fn save_peers(&self) {
        self.shared.save_peers();
    }

    /// Peers that finished the handshake.
    pub fn peer_count(&self) -> usize {
        self.shared.ready_peers().len()
    }

    /// `(address, height, inbound)` of each ready peer.
    pub fn peers(&self) -> Vec<(SocketAddr, u64, bool)> {
        self.shared.ready_peers().iter().map(|p| (p.addr, p.height.load(Ordering::Relaxed), p.inbound)).collect()
    }

    /// Add a nonblock found locally (a miner) or received out of band, and announce it.
    pub fn submit_nonblock(&self, nb: &Nonblock) -> Result<Outcome, AcceptError> {
        match self.shared.process_nonblocks(std::slice::from_ref(nb), None) {
            Ok(mut v) => v.remove(0).map_err(AcceptError::Chain),
            Err(e) => {
                // A storage failure is fatal here too: the chain in memory may already
                // be ahead of the disk, so the node stops rather than mine on.
                self.shared.fail(e.clone());
                Err(AcceptError::Store(crate::storage::StoreError::Corrupt(e)))
            }
        }
    }

    pub fn submit_tx(&self, tx: Transaction) -> Result<Accepted, MempoolError> {
        self.shared.process_tx(tx, None)
    }

    pub fn with_chain<R>(&self, f: impl FnOnce(&mut PersistentChain) -> R) -> R {
        f(&mut self.shared.chain.lock().expect("chain"))
    }

    /// Re-check every waiting payment against the chain and drop what no longer fits.
    pub fn revalidate_mempool(&self) {
        let chain = self.shared.chain.lock().expect("chain");
        self.shared.mempool.lock().expect("mempool").revalidate(chain.chain());
    }

    pub fn with_mempool<R>(&self, f: impl FnOnce(&mut Mempool) -> R) -> R {
        f(&mut self.shared.mempool.lock().expect("mempool"))
    }

    pub fn reader(&self) -> ChainReader {
        self.shared.reader.clone()
    }

    /// Inbound connections currently holding a slot (including ones still handshaking).
    pub fn inbound_connections(&self) -> usize {
        self.shared.inbound_slots.lock().expect("slots").0
    }

    /// Transactions held back for a missing parent (bounded).
    pub fn orphan_count(&self) -> usize {
        self.shared.pending_txs.lock().expect("pending").orphans.len()
    }

    /// Outbound peers replaced after the tip had gone stale.
    pub fn rotated_outbound(&self) -> u64 {
        self.shared.rotated.load(Ordering::Relaxed)
    }

    /// Feeler connections that reached the end of the handshake.
    pub fn feelers_completed(&self) -> u64 {
        self.shared.feelers_done.load(Ordering::Relaxed)
    }

    /// Inbound peers dropped to make room for newcomers.
    pub fn evicted_connections(&self) -> u64 {
        self.shared.evicted.load(Ordering::Relaxed)
    }

    /// Connections accepted since start (refused ones are not counted).
    pub fn accepted_connections(&self) -> u64 {
        self.shared.accepted.load(Ordering::Relaxed)
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.shared.bans.lock().expect("bans").is_banned(ip, self.shared.now())
    }

    /// The latest bans, oldest first (at most 64).
    pub fn recent_bans(&self) -> Vec<BanRecord> {
        self.shared.ban_log.lock().expect("ban log").iter().cloned().collect()
    }

    pub fn ban(&self, ip: IpAddr) {
        self.shared.ban(ip, "banned by the operator");
    }

    /// Let an address connect again before its ban runs out (the operator's call).
    pub fn unban(&self, ip: IpAddr) {
        self.shared.bans.lock().expect("bans").unban(ip);
        let now = self.shared.now();
        for r in self.shared.ban_log.lock().expect("ban log").iter_mut().filter(|r| r.ip == ip) {
            r.until = r.until.min(now);
        }
    }

    /// The reason the node stopped itself, if a storage error did.
    pub fn fatal_error(&self) -> Option<String> {
        self.shared.fatal.lock().expect("fatal").clone()
    }

    pub fn shutdown(&self) {
        self.shared.save_peers();
        self.shared.shutdown.store(true, Ordering::Relaxed);
        for p in self.shared.peers.lock().expect("peers").values() {
            p.close();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(rt) = self.rt.lock().expect("runtime").take() {
            rt.shutdown_background(); // never blocks, and is allowed inside another runtime
        }
    }
}

// ───────────── writer task ─────────────

/// Owns the write side of one connection. A write that stalls for the write
/// timeout (the peer stopped reading) closes the connection.
async fn writer_task(peer: Arc<Peer>, mut rx: mpsc::Receiver<Vec<u8>>, mut writer: AsyncSecureWriter, write_timeout: Duration) {
    loop {
        tokio::select! {
            frame = rx.recv() => {
                let Some(frame) = frame else { break };
                let n = frame.len();
                match tokio::time::timeout(write_timeout, writer.send(&frame)).await {
                    Ok(Ok(())) => {
                        peer.queued_bytes.fetch_sub(n, Ordering::Relaxed);
                    }
                    _ => {
                        peer.close();
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if peer.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
}

// ───────────── outbound management ─────────────

fn anchor_path(peers_file: &std::path::Path) -> PathBuf {
    peers_file.with_extension("anchors")
}

fn encode_anchors(list: &[(SocketAddr, [u8; 32])]) -> Vec<u8> {
    let mut o = ANCHOR_MAGIC.to_vec();
    o.push(list.len() as u8);
    for (a, key) in list {
        let ip6 = match a.ip() {
            IpAddr::V4(v) => v.to_ipv6_mapped(),
            IpAddr::V6(v) => v,
        };
        o.extend_from_slice(&ip6.octets());
        o.extend_from_slice(&a.port().to_be_bytes());
        o.extend_from_slice(key);
    }
    let sum = crate::hash::sha256d(&o);
    o.extend_from_slice(&sum);
    o
}

fn load_anchors(path: &std::path::Path) -> Vec<(SocketAddr, [u8; 32])> {
    let Ok(b) = std::fs::read(path) else { return Vec::new() };
    if b.len() < 4 + 1 + 32 || &b[..4] != ANCHOR_MAGIC {
        return Vec::new();
    }
    let (body, sum) = b.split_at(b.len() - 32);
    if crate::hash::sha256d(body) != sum {
        return Vec::new();
    }
    let n = body[4] as usize;
    if body.len() != 5 + n * 50 || n > MAX_ANCHORS {
        return Vec::new();
    }
    (0..n)
        .map(|i| {
            let o = &body[5 + i * 50..5 + (i + 1) * 50];
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&o[..16]).expect("16 bytes"));
            let addr = SocketAddr::new(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), u16::from_be_bytes([o[16], o[17]]));
            (addr, <[u8; 32]>::try_from(&o[18..50]).expect("32 bytes"))
        })
        .collect()
}

impl Shared {
    /// Write the address book and the anchors (the outbound peers we are connected to).
    fn save_peers(&self) {
        let Some(path) = &self.cfg.peers_file else { return };
        let write = |p: &std::path::Path, bytes: &[u8]| {
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, p);
            }
        };
        write(path, &self.addrman.lock().expect("addrman").to_bytes());
        // Anchors are the nonblocks-only peers (as in Bitcoin Core): redialled first after a
        // restart, they cannot be swapped for an attacker's nodes by flooding the address book.
        let outbound: Vec<Arc<Peer>> = self.ready_peers().into_iter().filter(|p| !p.inbound).collect();
        let block_only: Vec<&Arc<Peer>> = outbound.iter().filter(|p| p.block_only).collect();
        let pick: Vec<&Arc<Peer>> = if block_only.is_empty() { outbound.iter().collect() } else { block_only };
        let anchors: Vec<(SocketAddr, [u8; 32])> = pick.iter().map(|p| (p.addr, p.remote_key)).take(MAX_ANCHORS).collect();
        if !anchors.is_empty() {
            write(&anchor_path(path), &encode_anchors(&anchors));
        }
    }
}

/// One dial attempt, run to the end of the connection. The dial is recorded here, before
/// the returned future first runs: on a busy machine the task may start only after the
/// manager's next round, which must already see it (or it dials a second peer, or the
/// same address twice).
fn begin_dial(shared: &Arc<Shared>, addr: SocketAddr, kind: Dial) -> impl Future<Output = ()> + Send + 'static {
    shared.dialing.lock().expect("dialing").insert(addr);
    match kind {
        Dial::Feeler => drop(shared.feelers.lock().expect("feelers").insert(addr)),
        Dial::BlockOnly => drop(shared.block_dialing.lock().expect("dialing").insert(addr)),
        Dial::Full => {}
    }
    dial_once(shared.clone(), addr, kind)
}

async fn dial_once(shared: Arc<Shared>, addr: SocketAddr, kind: Dial) {
    shared.addrman.lock().expect("addrman").attempt(&addr, shared.now());
    if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
        run_peer(shared.clone(), stream, addr, false, None, kind == Dial::BlockOnly).await;
    }
    shared.feelers.lock().expect("feelers").remove(&addr);
    shared.block_dialing.lock().expect("dialing").remove(&addr);
    shared.dialing.lock().expect("dialing").remove(&addr);
}

/// Keeps `target_outbound` connections going from the address book: anchors first,
/// then addresses picked at random from the book, never two in one network group,
/// never one we already have, are dialling or have banned.
async fn manager_loop(shared: Arc<Shared>, mut anchors: Vec<SocketAddr>) {
    let mut last_save = Instant::now();
    let mut last_feeler = Instant::now();
    let mut last_dns: Option<Instant> = None;
    let mut no_full_since: Option<Instant> = None;
    shared.tip_at.store(shared.now(), Ordering::Relaxed);
    while !shared.shutdown.load(Ordering::Relaxed) {
        let now = shared.now();
        shared.bans.lock().expect("bans").purge(now);

        // DNS seeds: only when the book is nearly empty, so a healthy node never leans on them.
        if !shared.cfg.dns_seeds.is_empty() && shared.addrman.lock().expect("addrman").len() < 16 && last_dns.is_none_or(|t| t.elapsed() >= shared.cfg.dns_retry) {
            last_dns = Some(Instant::now());
            for host in &shared.cfg.dns_seeds {
                if let Ok(Ok(found)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(host.as_str())).await {
                    let mut book = shared.addrman.lock().expect("addrman");
                    // A name server is one source: its answers all share one bucket share.
                    let source = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0);
                    for a in found.take(32) {
                        book.add(&[NetAddr { addr: a, time: now }], &source, now);
                    }
                }
            }
        }

        let feelers: HashSet<SocketAddr> = shared.feelers.lock().expect("feelers").clone();
        let (connected, outbound, block_peers): (HashSet<SocketAddr>, Vec<Arc<Peer>>, usize) = {
            let peers = shared.peers.lock().expect("peers");
            // A peer we closed may linger in the map for a moment on a busy machine; counting it
            // would make the next round close a second, good peer in its place.
            let out = || peers.values().filter(|p| !p.inbound && !feelers.contains(&p.addr) && !p.closed.load(Ordering::Relaxed));
            (peers.values().map(|p| p.addr).collect(), out().filter(|p| !p.block_only).cloned().collect(), out().filter(|p| p.block_only).count())
        };
        let mut outbound_addrs: Vec<SocketAddr> = shared.peers.lock().expect("peers").values().filter(|p| !p.inbound).map(|p| p.addr).collect();
        let dialing: HashSet<SocketAddr> = shared.dialing.lock().expect("dialing").clone();
        let block_dialing: HashSet<SocketAddr> = shared.block_dialing.lock().expect("dialing").clone();
        // A dial stays in `dialing` for as long as its connection lives, so count only the
        // ones that have not become a peer yet (otherwise one peer is counted twice).
        let pending_dials = dialing.iter().filter(|d| !connected.contains(d) && !feelers.contains(d) && !block_dialing.contains(d)).count();
        let pending_block = block_dialing.iter().filter(|d| !connected.contains(d)).count();
        // Anchors are redialled as nonblocks-only connections when the node keeps any.
        let block_target = if shared.cfg.target_outbound > 0 { shared.cfg.block_relay_outbound } else { 0 };
        let mut picked: HashSet<SocketAddr> = HashSet::new();

        // Stale tip: nothing new for a long while may mean our peers are hiding the real chain
        // from us. Try one extra outbound peer; once the tip moves again, let the least useful go.
        let stale = now.saturating_sub(shared.tip_at.load(Ordering::Relaxed)) > shared.cfg.stale_tip_after.as_secs();
        let target = shared.cfg.target_outbound + usize::from(stale);
        let ceiling = shared.cfg.limits.max_outbound + usize::from(stale);
        if !stale && outbound.len() > shared.cfg.target_outbound {
            let manual = shared.manual.lock().expect("manual").clone();
            let worst = outbound.iter().filter(|p| !manual.contains(&p.addr)).min_by_key(|p| (p.last_block.load(Ordering::Relaxed), std::cmp::Reverse(p.since)));
            if let Some(p) = worst {
                p.close();
                shared.rotated.fetch_add(1, Ordering::Relaxed);
            }
        }
        if outbound.len() + pending_dials < target && outbound.len() < ceiling {
            let me = *shared.advertise.lock().expect("advertise");
            let usable = |a: &SocketAddr| !connected.contains(a) && !dialing.contains(a) && Some(*a) != me && !shared.bans.lock().expect("bans").is_banned(a.ip(), now);
            let from_anchor = if block_target == 0 { anchors.iter().position(&usable).map(|i| anchors.remove(i)) } else { None };
            let pick = from_anchor.or_else(|| {
                // Local/private addresses share one pseudo-group and are exempt from the spread rule.
                let avoid: HashSet<Group> = outbound_addrs.iter().chain(dialing.iter()).map(group_of).filter(|g| *g != [0; 5]).collect();
                let book = shared.addrman.lock().expect("addrman");
                // When the tip is stale, an address a feeler just probed is still a fine candidate.
                let when = if stale { u64::MAX } else { now };
                book.select_where(&mut os_rng, &avoid, when, &usable)
            });
            if let Some(addr) = pick {
                picked.insert(addr);
                outbound_addrs.push(addr);
                tokio::spawn(begin_dial(&shared, addr, Dial::Full));
            }
        }
        // Ordinary peers first (as in Bitcoin Core): a node whose only connection carries
        // nonblocks alone would never hear of a transaction nor pass its own on. On a small
        // network the one address it knows must become an ordinary peer.
        let have_full = outbound.iter().any(|p| p.ready.load(Ordering::Relaxed));
        if have_full && block_peers + pending_block < block_target {
            let me = *shared.advertise.lock().expect("advertise");
            let usable = |a: &SocketAddr| !connected.contains(a) && !dialing.contains(a) && !picked.contains(a) && Some(*a) != me && !shared.bans.lock().expect("bans").is_banned(a.ip(), now);
            let pick = anchors.iter().position(&usable).map(|i| anchors.remove(i)).or_else(|| {
                let avoid: HashSet<Group> = outbound_addrs.iter().chain(dialing.iter()).map(group_of).filter(|g| *g != [0; 5]).collect();
                let book = shared.addrman.lock().expect("addrman");
                book.select_where(&mut os_rng, &avoid, now, &usable)
            });
            if let Some(addr) = pick {
                picked.insert(addr);
                tokio::spawn(begin_dial(&shared, addr, Dial::BlockOnly));
            }
        }
        // Every ordinary peer is gone and only nonblocks-only ones are left (on a small network,
        // or after an outage): after a while, redial one of them as an ordinary peer. Failed
        // dials to dead addresses in the meantime do not reset the wait.
        if !have_full && block_peers > 0 {
            let since = *no_full_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= shared.cfg.manage_interval * 30 {
                no_full_since = None;
                let victim = shared.peers.lock().expect("peers").values().find(|p| p.block_only && !p.inbound).cloned();
                if let Some(p) = victim {
                    p.close();
                    let (shared, addr) = (shared.clone(), p.addr);
                    tokio::spawn(async move {
                        // Let the old connection go first: the peer would refuse a second one,
                        // and its end clears the address from `dialing`. Meanwhile the book does
                        // not offer it (it was tried moments ago), so nobody else dials it.
                        shared.nap(Duration::from_secs(1)).await;
                        begin_dial(&shared, addr, Dial::Full).await;
                    });
                }
            }
        } else {
            no_full_since = None;
        }
        // A feeler: test one address we have never reached, without using an outbound slot.
        // Only nodes that manage their own outbound connections run feelers; a node that was
        // only told whom to `connect` to never dials anyone else.
        if shared.cfg.target_outbound > 0 && !shared.cfg.feeler_every.is_zero() && last_feeler.elapsed() >= shared.cfg.feeler_every && feelers.is_empty() {
            last_feeler = Instant::now();
            let me = *shared.advertise.lock().expect("advertise");
            let pick = shared.addrman.lock().expect("addrman").select_new(&mut os_rng, now).filter(|a| !connected.contains(a) && !dialing.contains(a) && !picked.contains(a) && Some(*a) != me);
            if let Some(addr) = pick {
                tokio::spawn(begin_dial(&shared, addr, Dial::Feeler));
            }
        }
        if last_save.elapsed() > Duration::from_secs(60) {
            shared.save_peers();
            last_save = Instant::now();
        }
        shared.nap(shared.cfg.manage_interval).await;
    }
}

// ───────────── connection management ─────────────

/// Check the limits and, when the connection may come in, reserve its slot.
fn admit(shared: &Shared, ip: IpAddr) -> Result<Arc<Slot>, Refusal> {
    let mut slots = shared.inbound_slots.lock().expect("slots");
    let from_ip = slots.1.get(&ip).copied().unwrap_or(0);
    let bans = shared.bans.lock().expect("bans");
    admit_inbound(&shared.cfg.limits, &bans, ip, shared.now(), slots.0, from_ip)?;
    slots.0 += 1;
    *slots.1.entry(ip).or_insert(0) += 1;
    let slot = Arc::new(Slot { ip, since: Instant::now(), ready: AtomicBool::new(false), killed: AtomicBool::new(false), kill: tokio::sync::Notify::new(), released: AtomicBool::new(false) });
    shared.slot_registry.lock().expect("registry").insert(shared.next_id.fetch_add(1, Ordering::Relaxed), slot.clone());
    Ok(slot)
}

/// Give a connection's slot back; safe to call twice (eviction and task end).
fn release_slot(shared: &Shared, slot: &Arc<Slot>) {
    if slot.released.swap(true, Ordering::AcqRel) {
        return;
    }
    shared.slot_registry.lock().expect("registry").retain(|_, s| !Arc::ptr_eq(s, slot));
    let mut slots = shared.inbound_slots.lock().expect("slots");
    slots.0 = slots.0.saturating_sub(1);
    if let Some(c) = slots.1.get_mut(&slot.ip) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            slots.1.remove(&slot.ip);
        }
    }
}

/// Connections still in their handshake for at least this long are dropped first when full.
const HANDSHAKE_GRACE: Duration = Duration::from_secs(1);

/// Drop the least useful inbound peer, freeing its slot at once. False if everyone is protected.
fn evict_one(shared: &Shared) -> bool {
    // First choice: the connection that has been stuck in its handshake the longest.
    let stalled =
        shared.slot_registry.lock().expect("registry").values().filter(|sl| !sl.ready.load(Ordering::Relaxed) && sl.since.elapsed() >= HANDSHAKE_GRACE).max_by_key(|sl| sl.since.elapsed()).cloned();
    if let Some(sl) = stalled {
        sl.killed.store(true, Ordering::Relaxed);
        sl.kill.notify_one();
        release_slot(shared, &sl);
        shared.evicted.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let now = shared.now();
    let cands: Vec<EvictCand> = shared
        .peers
        .lock()
        .expect("peers")
        .values()
        .filter(|p| p.inbound && !p.closed.load(Ordering::Relaxed) && p.ready.load(Ordering::Relaxed))
        .map(|p| EvictCand {
            id: p.id,
            group: group_of(&p.addr),
            age: now.saturating_sub(p.since),
            last_block: p.last_block.load(Ordering::Relaxed),
            last_tx: p.last_tx.load(Ordering::Relaxed),
            ready: p.ready.load(Ordering::Relaxed),
        })
        .collect();
    let Some(id) = choose_eviction(&cands, shared.evict_key) else { return false };
    let victim = shared.peers.lock().expect("peers").get(&id).cloned();
    let Some(v) = victim else { return false };
    v.close();
    if let Some(sl) = &v.slot {
        sl.killed.store(true, Ordering::Relaxed);
        release_slot(shared, sl);
    }
    shared.evicted.fetch_add(1, Ordering::Relaxed);
    true
}

async fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        let accepted = tokio::select! {
            r = listener.accept() => Some(r),
            _ = tokio::time::sleep(Duration::from_millis(100)) => None,
        };
        let Some(accepted) = accepted else { continue };
        match accepted {
            Ok((stream, addr)) => {
                // Decide and reserve the slot in one step, here, before any task exists.
                // A full node makes room for a newcomer by dropping the least useful
                // inbound peer (see `choose_eviction`), so holding every slot is not a lock-out.
                let mut verdict = admit(&shared, addr.ip());
                if matches!(verdict, Err(Refusal::InboundFull)) && evict_one(&shared) {
                    verdict = admit(&shared, addr.ip());
                }
                let token = match verdict {
                    Ok(t) => t,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                shared.accepted.fetch_add(1, Ordering::Relaxed);
                let s = shared.clone();
                tokio::spawn(async move {
                    run_peer(s.clone(), stream, addr, true, Some(token.clone()), false).await;
                    release_slot(&s, &token);
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn outbound_loop(shared: Arc<Shared>, addr: SocketAddr) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        let banned = shared.bans.lock().expect("bans").is_banned(addr.ip(), shared.now());
        let outbound = shared.peers.lock().expect("peers").values().filter(|p| !p.inbound && !p.block_only).count();
        let already = shared.peers.lock().expect("peers").values().any(|p| !p.inbound && p.addr == addr);
        if !banned
            && !already
            && outbound < shared.cfg.limits.max_outbound
            && let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await
        {
            run_peer(shared.clone(), stream, addr, false, None, false).await;
        }
        shared.nap(shared.cfg.reconnect_every).await;
    }
}

async fn run_peer(shared: Arc<Shared>, stream: TcpStream, addr: SocketAddr, inbound: bool, slot: Option<Arc<Slot>>, block_only: bool) {
    let _ = stream.set_nodelay(true);
    // Nothing is spoken before the encrypted channel exists. The dialler is the
    // Noise initiator; a peer that is not speaking Noise (or is on another network)
    // fails here and is dropped, costing us one handshake and nothing else.
    let hs = establish_async(stream, !inbound, &shared.identity, shared.magic, shared.cfg.handshake_timeout);
    let secured = match &slot {
        Some(sl) => tokio::select! {
            r = hs => r,
            _ = sl.kill.notified() => return,
        },
        None => hs.await,
    };
    let Ok(secured) = secured else { return };
    if slot.as_ref().is_some_and(|sl| sl.killed.load(Ordering::Relaxed)) {
        return;
    }
    // A pinned address must present the key we pinned; anything else is a different
    // party (or a man in the middle). Hang up, but do not ban: it may be a key rotation.
    if !inbound && shared.pins.lock().expect("pins").get(&addr).is_some_and(|k| *k != secured.remote_static) {
        return;
    }
    let (mut reader, writer) = (secured.reader, secured.writer);
    let (queue, rx) = mpsc::channel::<Vec<u8>>(MAX_QUEUE_MSGS);
    let peer = Arc::new(Peer {
        id: shared.next_id.fetch_add(1, Ordering::Relaxed),
        addr,
        inbound,
        queue,
        queued_bytes: AtomicUsize::new(0),
        ready: AtomicBool::new(false),
        height: AtomicU64::new(0),
        nonce: AtomicU64::new(0),
        remote_key: secured.remote_static,
        known: Mutex::new(HashSet::new()),
        closed: AtomicBool::new(false),
        since: shared.now(),
        last_block: AtomicU64::new(0),
        last_tx: AtomicU64::new(0),
        slot: slot.clone(),
        block_only,
        relay: AtomicBool::new(false),
    });
    shared.peers.lock().expect("peers").insert(peer.id, peer.clone());
    tokio::spawn(writer_task(peer.clone(), rx, writer, shared.cfg.write_timeout));
    let now = Instant::now();
    let (mb, mr) = shared.cfg.msg_budget;
    let (bb, br) = shared.cfg.byte_budget;
    let mut session = Session {
        got_version: false,
        got_verack: false,
        score: Misbehavior::default(),
        msgs: TokenBucket::new(mb, mr, 0),
        bytes: TokenBucket::new(bb, br, 0),
        requested: HashMap::new(),
        requested_tx: HashMap::new(),
        served: TokenBucket::new(shared.cfg.serve_budget.0, shared.cfg.serve_budget.1, 0),
        unsolicited_pending: false,
        awaiting_addr: false,
        answered_getaddr: false,
        addr_budget: TokenBucket::new(shared.cfg.addr_budget.0, shared.cfg.addr_budget.1, 0),
        want: VecDeque::new(),
        pending: Vec::new(),
        more_headers: false,
        seen_headers: HashMap::new(),
        headers_from: None,
        awaiting_headers: 0,
        epoch: now,
        last_recv: now,
        last_ping: now,
        started: now,
    };
    let version = Message::Version(VersionMsg {
        protocol: PROTOCOL_VERSION,
        services: 0,
        time: shared.now(),
        nonce: shared.nonce,
        genesis: shared.genesis,
        height: shared.height(),
        listen_port: shared.listen_port,
        relay: !block_only,
        seen_ip: Some(addr.ip()),
        user_agent: shared.cfg.user_agent.clone(),
    });
    peer.send(shared.magic, &version);

    let mut frames = FrameReader::new(shared.magic);
    let mut inbuf: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    'conn: while !shared.shutdown.load(Ordering::Relaxed) && !peer.closed.load(Ordering::Relaxed) {
        tokio::select! {
            r = reader.read_plain(&mut inbuf) => {
                if r.is_err() {
                    break;
                }
                frames.feed(&inbuf);
                inbuf.clear();
                loop {
                    match frames.next_message() {
                        Ok(Some((msg, len))) => {
                            session.last_recv = Instant::now();
                            // Messages that touch the disk or the chain/mempool locks run where
                            // blocking is allowed; the rest are answered right here.
                            let heavy = matches!(
                                msg,
                                Message::Version(_)
                                    | Message::Verack
                                    | Message::Inv(_)
                                    | Message::GetData(_)
                                    | Message::GetHeaders { .. }
                                    | Message::Headers(_)
                                    | Message::Tx(_)
                                    | Message::Nonblock(_)
                            );
                            let res = if heavy {
                                tokio::task::block_in_place(|| handle(&shared, &peer, &mut session, msg, len))
                            } else {
                                handle(&shared, &peer, &mut session, msg, len)
                            };
                            if res.is_err() {
                                break 'conn;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            // Bad magic, unknown command, oversize, bad checksum, malformed: all provable abuse.
                            shared.ban(addr.ip(), "sent a malformed message");
                            break 'conn;
                        }
                    }
                }
            }
            _ = tick.tick() => {}
        }
        let ready = peer.ready.load(Ordering::Relaxed);
        if let Some(sl) = &slot {
            if ready {
                sl.ready.store(true, Ordering::Relaxed);
            }
            if sl.killed.load(Ordering::Relaxed) {
                break;
            }
        }
        if ready && !inbound && shared.feelers.lock().expect("feelers").contains(&addr) {
            shared.feelers_done.fetch_add(1, Ordering::Relaxed);
            break; // a feeler's job ends at a finished handshake
        }
        if !ready && session.started.elapsed() > shared.cfg.handshake_timeout {
            break;
        }
        if session.last_recv.elapsed() > shared.cfg.idle_timeout {
            break;
        }
        // A peer that was asked for data and never sent it is holding a sync window
        // hostage: connect what did arrive, then let it go (no ban: slow is not malicious).
        let timeout = shared.cfg.request_timeout;
        session.requested_tx.retain(|_, t| t.elapsed() < timeout);
        if session.requested.values().any(|t| t.elapsed() > timeout) {
            let _ = tokio::task::block_in_place(|| flush_pending(&shared, &peer, &mut session));
            break;
        }
        if ready && session.last_ping.elapsed() > shared.cfg.ping_interval {
            session.last_ping = Instant::now();
            peer.send(shared.magic, &Message::Ping(shared.now()));
        }
    }
    shared.peers.lock().expect("peers").remove(&peer.id);
    shared.ip_votes.lock().expect("ip votes").remove(&peer.id);
    peer.close();
}

// ───────────── protocol ─────────────

/// `Err(())` means: drop this peer.
fn misbehave(shared: &Shared, peer: &Peer, s: &mut Session, pts: u32, why: &'static str) -> Result<(), ()> {
    if s.score.add(pts) {
        shared.ban(peer.addr.ip(), why);
        return Err(());
    }
    Ok(())
}

fn handle(shared: &Arc<Shared>, peer: &Arc<Peer>, s: &mut Session, msg: Message, len: usize) -> Result<(), ()> {
    // The budget limits what a peer pushes at us unasked. Answers to our own
    // requests are free: they are bounded by the requests we chose to make, and
    // an honest peer must be able to send a whole chain at full speed.
    let answer = match &msg {
        Message::Nonblock(nb) => s.requested.contains_key(&nb.header.hash()),
        Message::Tx(tx) => s.requested_tx.contains_key(&tx.txid()),
        Message::Headers(_) => s.awaiting_headers > 0,
        Message::NotFound(_) => true,
        Message::Addr(_) => s.awaiting_addr,
        _ => false,
    };
    if !answer {
        let ms = s.epoch.elapsed().as_millis() as u64;
        if !s.msgs.allow(1.0, ms) || !s.bytes.allow(len as f64, ms) {
            // Over budget: the message is dropped unread; persistent flooding is a ban.
            return misbehave(shared, peer, s, points::RATE_EXCEEDED, "sent too much too fast");
        }
    }
    // Before the handshake completes only version and verack are allowed.
    let handshaking = !(s.got_version && s.got_verack);
    if handshaking && !matches!(msg, Message::Version(_) | Message::Verack) {
        misbehave(shared, peer, s, points::HANDSHAKE, "broke the handshake")?;
        return Err(());
    }
    match msg {
        Message::Version(v) => {
            if s.got_version {
                misbehave(shared, peer, s, points::HANDSHAKE, "broke the handshake")?;
                return Err(());
            }
            if v.protocol != PROTOCOL_VERSION || v.genesis != shared.genesis || v.nonce == shared.nonce {
                return Err(()); // another network, another protocol, or ourselves: just hang up
            }
            // A second connection to the same node (both dialled each other) is closed. The
            // nonce alone does not prove that: it is sent to every peer, so anyone could
            // claim an honest node's nonce first and get that node turned away. Only a
            // connection from the same address counts as the same node.
            let ip = peer.addr.ip().to_canonical();
            let dup = shared.peers.lock().expect("peers").values().any(|p| p.id != peer.id && p.nonce.load(Ordering::Relaxed) == v.nonce && p.addr.ip().to_canonical() == ip);
            if dup {
                return Err(());
            }
            peer.nonce.store(v.nonce, Ordering::Relaxed);
            peer.height.store(v.height, Ordering::Relaxed);
            peer.relay.store(!peer.block_only && v.relay, Ordering::Relaxed);
            // Only peers we chose report our address: anyone can dial in and lie about it.
            if !peer.inbound {
                shared.note_seen_ip(peer, v.seen_ip);
            }
            // A peer that dialled us and accepts peers itself: learn where it can be reached
            // (the address the connection came from, with the port it says it listens on)
            // and tell two other peers. A feeler checks the address before it is trusted.
            if peer.inbound && v.listen_port != 0 {
                let addr = SocketAddr::new(peer.addr.ip(), v.listen_port);
                let me = *shared.advertise.lock().expect("advertise");
                let now = shared.now();
                if Some(addr) != me && shared.addrman.lock().expect("addrman").add(&[NetAddr { addr, time: now }], &peer.addr, now) > 0 {
                    let mut relayed = 0;
                    for p in shared.addr_peers() {
                        if p.id != peer.id && relayed < 2 && p.mark_known(addr_hash(&addr)) {
                            p.send(shared.magic, &Message::Addr(vec![NetAddr { addr, time: now }]));
                            relayed += 1;
                        }
                    }
                }
            }
            s.got_version = true;
            peer.send(shared.magic, &Message::Verack);
            finish_handshake(shared, peer, s);
        }
        Message::Verack => {
            s.got_verack = true;
            finish_handshake(shared, peer, s);
        }
        Message::Ping(n) => {
            peer.send(shared.magic, &Message::Pong(n));
        }
        Message::Pong(_) => {}
        Message::Inv(items) => {
            let mut want = Vec::new();
            let mut ask_headers = false;
            for it in items {
                peer.mark_known(it.hash);
                match it.kind {
                    InvKind::Nonblock => {
                        let known = shared.reader.entry(&it.hash).ok().flatten().is_some();
                        if !known && !s.requested.contains_key(&it.hash) {
                            ask_headers = true; // learn its ancestry before fetching bodies
                        }
                    }
                    // A nonblocks-only connection carries no transactions.
                    InvKind::Tx if !peer.relay.load(Ordering::Relaxed) => {}
                    InvKind::Tx => {
                        let have = shared.mempool.lock().expect("mempool").contains(&it.hash);
                        if !have && !s.requested_tx.contains_key(&it.hash) && want.len() < 100 && s.requested_tx.len() < MAX_REQUESTED_TX {
                            s.requested_tx.insert(it.hash, Instant::now());
                            want.push(it);
                        }
                    }
                }
            }
            if !want.is_empty() {
                peer.send(shared.magic, &Message::GetData(want));
            }
            if ask_headers {
                request_headers(shared, peer, s);
            }
        }
        Message::GetData(items) => {
            if items.len() > MAX_SERVE_PER_GETDATA * 10 {
                misbehave(shared, peer, s, points::TOO_MANY_ITEMS, "sent too many items")?;
            }
            let mut missing = Vec::new();
            let mut bodies = 0;
            for it in items {
                match it.kind {
                    InvKind::Tx if !peer.relay.load(Ordering::Relaxed) => missing.push(it),
                    InvKind::Tx => {
                        let found = shared.mempool.lock().expect("mempool").get(&it.hash); // guard dropped here
                        match found {
                            Some(tx) => {
                                let ms = s.epoch.elapsed().as_millis() as u64;
                                if s.served.allow(tx.encode().len() as f64, ms) {
                                    peer.send(shared.magic, &Message::Tx((*tx).clone()));
                                }
                            }
                            None => missing.push(it),
                        }
                    }
                    InvKind::Nonblock => {
                        if bodies >= MAX_SERVE_PER_GETDATA {
                            continue;
                        }
                        let entry = shared.reader.entry(&it.hash).ok().flatten().filter(|e| !e.invalid);
                        match entry.as_ref().map(|_| shared.reader.nonblock(&it.hash)) {
                            Some(Ok(Some(nb))) => {
                                // What we send back is budgeted by its size: a peer cannot turn a
                                // tiny request into unlimited bandwidth. Over budget: stop here.
                                let ms = s.epoch.elapsed().as_millis() as u64;
                                if !s.served.allow(nb.encode().len() as f64, ms) {
                                    break;
                                }
                                bodies += 1;
                                peer.send(shared.magic, &Message::Nonblock((*nb).clone()));
                                // A peer that syncs from us says nothing else about its progress.
                                if let Some(e) = &entry {
                                    peer.height.fetch_max(e.height, Ordering::Relaxed);
                                }
                            }
                            _ => missing.push(it),
                        }
                    }
                }
            }
            if !missing.is_empty() {
                peer.send(shared.magic, &Message::NotFound(missing));
            }
        }
        Message::NotFound(items) => {
            for it in items {
                s.requested.remove(&it.hash);
                s.requested_tx.remove(&it.hash);
            }
        }
        Message::GetHeaders { locator, stop } => {
            // Fork point: the first locator entry that is on our active chain.
            let mut from = 0u64;
            for h in &locator {
                if let Ok(Some(e)) = shared.reader.entry(h)
                    && shared.reader.hash_at(e.height).ok().flatten() == Some(*h)
                {
                    from = e.height;
                    break;
                }
            }
            // A locator starts at the asker's own tip: when that is on our chain, it tells us how
            // far the peer has come (the height of the version message is only where it began).
            if locator.first().is_some_and(|h| shared.reader.hash_at(from).ok().flatten() == Some(*h)) {
                peer.height.fetch_max(from, Ordering::Relaxed);
            }
            let mut headers = Vec::new();
            let mut height = from + 1;
            while headers.len() < MAX_HEADERS {
                let Ok(Some(hash)) = shared.reader.hash_at(height) else { break };
                let Ok(Some(header)) = shared.reader.header(&hash) else { break }; // index only: no body is read
                headers.push(header);
                if hash == stop {
                    break;
                }
                height += 1;
            }
            let ms = s.epoch.elapsed().as_millis() as u64;
            if s.served.allow((headers.len() * 84 + 5) as f64, ms) {
                peer.send(shared.magic, &Message::Headers(headers));
            }
        }
        Message::Headers(hs) => {
            s.awaiting_headers = s.awaiting_headers.saturating_sub(1);
            if hs.is_empty() {
                s.more_headers = false;
                s.headers_from = None;
                return Ok(());
            }
            // The first header must attach to something we know: stored, or shown by this peer.
            if shared.reader.entry(&hs[0].prev).ok().flatten().is_none() && !s.seen_headers.contains_key(&hs[0].prev) {
                return misbehave(shared, peer, s, points::USELESS_HEADERS, "sent headers that attach to nothing");
            }
            if s.seen_headers.len() + hs.len() > MAX_SEEN_HEADERS {
                s.seen_headers.retain(|h, _| shared.reader.entry(h).ok().flatten().is_none());
                if s.seen_headers.len() + hs.len() > MAX_SEEN_HEADERS {
                    // A long chain that still has not caught up with ours: stop following it.
                    s.seen_headers.clear();
                    s.headers_from = None;
                    s.more_headers = false;
                    return Ok(());
                }
            }
            // Every header rule, in context (required bits, proof of work, time rules), before a
            // single body is asked for; then fetch only chains with enough work to matter.
            let now = shared.now();
            let verdict = {
                let mut chain = shared.chain.lock().expect("chain");
                match chain.chain().check_headers(&hs, &mut s.seen_headers, now) {
                    Ok(entries) => {
                        let (last, tip) = *entries.last().expect("headers are not empty");
                        // The peer has this chain: its height is at least the last header's.
                        peer.height.fetch_max(tip.height, Ordering::Relaxed);
                        if tip.work >= chain.chain().anti_dos_work() {
                            // The bodies along this chain may be stored, however weak each is alone.
                            let mut path = Vec::new();
                            let mut cur = last;
                            while let Some(e) = s.seen_headers.get(&cur) {
                                path.push(cur);
                                cur = e.prev;
                            }
                            path.reverse();
                            chain.approve(path.iter().copied());
                            // Up to a known-valid nonblock, signatures need not be checked again.
                            if let Some(av) = chain.chain().params.assume_valid
                                && let Some(at) = path.iter().position(|h| *h == av)
                            {
                                chain.assume_valid(path[..=at].iter().copied());
                            }
                            Ok(Some(path))
                        } else {
                            Ok(None)
                        }
                    }
                    Err(e) => Err(e),
                }
            };
            let full = hs.len() == MAX_HEADERS;
            s.more_headers = full;
            match verdict {
                Ok(Some(path)) => {
                    s.headers_from = None;
                    for h in path {
                        if s.want.len() < MAX_WANT && shared.reader.entry(&h).ok().flatten().is_none() && !s.want.contains(&h) {
                            s.want.push_back(h);
                        }
                    }
                }
                // Too little work so far: a full batch may go on, a short one is a weak chain we skip.
                Ok(None) => {
                    s.headers_from = if full { Some(hs[hs.len() - 1].hash()) } else { None };
                }
                // Our clock or our own data, not the peer's doing.
                Err(ChainError::TimeTooNew | ChainError::Backing(_) | ChainError::Inconsistent | ChainError::TooDeep) => {
                    s.headers_from = None;
                    s.more_headers = false;
                    return Ok(());
                }
                Err(ChainError::Orphan) => return misbehave(shared, peer, s, points::USELESS_HEADERS, "sent headers that attach to nothing"),
                Err(_) => return misbehave(shared, peer, s, points::INVALID_NONBLOCK, "sent an invalid header"),
            }
            request_bodies(shared, peer, s);
            if s.want.is_empty() && s.requested.is_empty() && s.more_headers {
                request_headers(shared, peer, s);
            }
        }
        Message::Tx(tx) => {
            let txid = tx.txid();
            s.requested_tx.remove(&txid);
            peer.mark_known(txid);
            match shared.process_tx(tx, Some(peer.id)) {
                Ok(_) => peer.last_tx.store(shared.now().max(1), Ordering::Relaxed),
                Err(MempoolError::BadSignature | MempoolError::WrongLock | MempoolError::Tx(_) | MempoolError::Coinbase | MempoolError::Overspend) => {
                    misbehave(shared, peer, s, points::INVALID_TX, "sent invalid transactions")?
                }
                Err(_) => {} // policy outcomes (low fee, duplicate, unknown parent, full pool): not the peer's fault
            }
        }
        Message::GetAddr => {
            // Only to peers that dialled us, and only once: answering everyone, every time,
            // would let a crawler read out the whole address book.
            if peer.inbound && !s.answered_getaddr && peer.relay.load(Ordering::Relaxed) {
                s.answered_getaddr = true;
                let list = shared.addrman.lock().expect("addrman").sample(MAX_ADDRS, GETADDR_PERCENT, &mut os_rng, shared.now());
                peer.send(shared.magic, &Message::Addr(list));
            }
        }
        Message::Addr(_) if !peer.relay.load(Ordering::Relaxed) => {} // nonblocks-only: ignored
        Message::Addr(list) => {
            let solicited = std::mem::take(&mut s.awaiting_addr);
            if !solicited {
                let ms = s.epoch.elapsed().as_millis() as u64;
                if !s.addr_budget.allow(list.len() as f64, ms) {
                    return misbehave(shared, peer, s, points::RATE_EXCEEDED, "sent too much too fast");
                }
            }
            let me = *shared.advertise.lock().expect("advertise");
            let fresh: Vec<NetAddr> = list.iter().filter(|n| Some(n.addr) != me).copied().collect();
            let added = shared.addrman.lock().expect("addrman").add(&fresh, &peer.addr, shared.now());
            // A small, new, volunteered announcement is passed on to two other peers.
            if !solicited && added > 0 && fresh.len() <= 10 {
                let mut relayed = 0;
                for p in shared.addr_peers() {
                    // Mark EVERY address as known to this peer (no short-circuit), send if any was new.
                    let new_to_peer = fresh.iter().fold(false, |any, n| p.mark_known(addr_hash(&n.addr)) | any);
                    if p.id != peer.id && relayed < 2 && new_to_peer {
                        p.send(shared.magic, &Message::Addr(fresh.clone()));
                        relayed += 1;
                    }
                }
            }
        }
        Message::Nonblock(nb) => {
            let hash = nb.header.hash();
            let solicited = s.requested.remove(&hash).is_some();
            peer.mark_known(hash);
            if !solicited {
                // Unasked-for data must at least carry real work: a hash that meets the
                // header's own target is worthless if that target is trivially easy.
                let easy = bits_to_target(nb.header.bits).is_none_or(|t| t > shared.pow_limit);
                if easy || !nb.header.pow_valid() {
                    return misbehave(shared, peer, s, points::INVALID_NONBLOCK, "sent an invalid nonblock");
                }
                s.unsolicited_pending = true;
            }
            s.pending.push(nb);
            // Connect them in one group commit once nothing more is in flight (or the window is full).
            if !solicited || s.requested.is_empty() || s.pending.len() >= SYNC_WINDOW {
                flush_pending(shared, peer, s)?;
            }
        }
    }
    Ok(())
}

fn finish_handshake(shared: &Arc<Shared>, peer: &Arc<Peer>, s: &mut Session) {
    if !(s.got_version && s.got_verack) || peer.ready.swap(true, Ordering::Relaxed) {
        return;
    }
    let relay = peer.relay.load(Ordering::Relaxed);
    // Tell the new peer what is waiting in our mempool, then catch up if it is ahead.
    let ids: Vec<InvItem> = if !relay {
        Vec::new()
    } else {
        let pool = shared.mempool.lock().expect("mempool");
        pool.txids().into_iter().take(MAX_MEMPOOL_INV).map(|h| InvItem { kind: InvKind::Tx, hash: h }).collect()
    };
    if !ids.is_empty() {
        for it in &ids {
            peer.mark_known(it.hash);
        }
        peer.send(shared.magic, &Message::Inv(ids));
    }
    if peer.height.load(Ordering::Relaxed) > shared.height() {
        request_headers(shared, peer, s);
    }
    let now = shared.now();
    if !peer.inbound {
        // A completed handshake is what earns an address its place in `tried`.
        shared.addrman.lock().expect("addrman").good(&peer.addr, now);
        if relay && shared.addrman.lock().expect("addrman").len() < 2_000 {
            s.awaiting_addr = true;
            peer.send(shared.magic, &Message::GetAddr);
        }
    }
    if let Some(me) = *shared.advertise.lock().expect("advertise")
        && relay
    {
        peer.send(shared.magic, &Message::Addr(vec![NetAddr { addr: me, time: now }]));
    }
}

/// A key for "does this peer already know this address" in the per-peer known set.
fn addr_hash(a: &SocketAddr) -> Hash256 {
    crate::hash::sha256d(format!("addr:{a}").as_bytes())
}

fn request_headers(shared: &Shared, peer: &Peer, s: &mut Session) {
    s.awaiting_headers += 1;
    let mut locator = shared.locator();
    // Carry on along a chain the peer is still showing us, before our own.
    if let Some(from) = s.headers_from {
        locator.insert(0, from);
        locator.truncate(MAX_LOCATOR);
    }
    peer.send(shared.magic, &Message::GetHeaders { locator, stop: [0; 32] });
}

/// Ask for the next window of queued bodies.
fn request_bodies(shared: &Shared, peer: &Peer, s: &mut Session) {
    let mut items = Vec::new();
    while s.requested.len() + items.len() < SYNC_WINDOW {
        let Some(h) = s.want.pop_front() else { break };
        if shared.reader.entry(&h).ok().flatten().is_some() {
            continue; // arrived another way meanwhile
        }
        s.requested.insert(h, Instant::now());
        items.push(InvItem { kind: InvKind::Nonblock, hash: h });
    }
    if !items.is_empty() {
        peer.send(shared.magic, &Message::GetData(items));
    }
}

/// Connect the nonblocks received so far (one group commit) and carry on syncing.
fn flush_pending(shared: &Arc<Shared>, peer: &Arc<Peer>, s: &mut Session) -> Result<(), ()> {
    let batch = std::mem::take(&mut s.pending);
    let unsolicited = std::mem::take(&mut s.unsolicited_pending);
    let verdicts = match shared.process_nonblocks(&batch, Some(peer.id)) {
        Ok(v) => v,
        Err(e) => {
            shared.fail(e);
            return Err(());
        }
    };
    let mut need_parents = false;
    let mut bad = false;
    let mut weak = false;
    for v in &verdicts {
        match v {
            Ok(Outcome::AlreadyKnown) => {}
            Ok(_) => peer.last_block.store(shared.now().max(1), Ordering::Relaxed),
            Err(ChainError::Orphan) => need_parents = true,
            // Not the peer's doing: our clock, our depth limit, or our own storage.
            Err(ChainError::TimeTooNew | ChainError::TooDeep) => {}
            // Too weak to store; a chain of headers with enough work would vouch for it.
            Err(ChainError::LowWork) => weak = true,
            Err(ChainError::Backing(_) | ChainError::Inconsistent) => {
                shared.fail("storage inconsistency while connecting nonblocks".into());
                return Err(());
            }
            Err(_) => bad = true,
        }
    }
    if bad {
        misbehave(shared, peer, s, points::INVALID_NONBLOCK, "sent an invalid nonblock")?;
    }
    if weak && unsolicited {
        misbehave(shared, peer, s, points::UNSOLICITED, "sent data nobody asked for")?;
    }
    if need_parents {
        if unsolicited {
            // An unasked-for block that does not connect costs the sender something.
            misbehave(shared, peer, s, points::UNSOLICITED, "sent data nobody asked for")?;
        }
        request_headers(shared, peer, s);
    }
    request_bodies(shared, peer, s);
    if s.want.is_empty() && s.requested.is_empty() && s.more_headers {
        request_headers(shared, peer, s);
    }
    Ok(())
}
