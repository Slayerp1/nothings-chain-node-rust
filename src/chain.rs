//! Nonblock tree, active chain and UTXO state with full validation.
//!
//! * Every nonblock with a known parent and valid header is kept in a tree.
//! * The active chain is the branch with the most cumulative work (first seen
//!   wins ties).
//! * Connecting a nonblock records undo data, so disconnecting is exact and a
//!   reorg can move to any branch. A reorg that hits an invalid nonblock rolls
//!   back to the previous chain and marks that nonblock (and its descendants in
//!   the branch) invalid.
//!
//! The tree keeps only headers in memory. Full nonblocks and undo data are
//! fetched through a `Backing` (disk with a cache in production, a plain map
//! in `MemoryBacking`), so long chains do not have to fit in RAM.

use crate::cache::Lru;
use crate::hash::Hash256;
use crate::nonblock::{Nonblock, NonblockHeader};
use crate::params::{Deployment, MAX_MONEY, Params, VERSIONBITS_MASK, VERSIONBITS_TOP};
use crate::pow::{Work, bits_to_target, hash_meets_target, retarget};
use crate::tx::{OutPoint, SpendError, Transaction, TxError, TxOut, is_final};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoEntry {
    pub out: TxOut,
    pub height: u64,
    pub coinbase: bool,
}

/// Where full nonblocks and undo data live. Writes happen before the chain
/// state they describe changes, so a failure leaves the chain untouched.
pub trait Backing: Send + Sync {
    /// Store a nonblock body together with its tree entry.
    fn put_nonblock(&self, hash: &Hash256, entry: &EntryData, nb: &Arc<Nonblock>) -> Result<(), BackingError>;
    /// The tree entry of a nonblock, if known. The tree itself lives in the
    /// backing store, not in the chain's memory.
    fn get_entry(&self, hash: &Hash256) -> Result<Option<EntryData>, BackingError>;
    /// Permanently flag a nonblock as invalid.
    fn mark_invalid(&self, hash: &Hash256) -> Result<(), BackingError>;
    fn get_nonblock(&self, hash: &Hash256) -> Result<Arc<Nonblock>, BackingError>;
    fn put_undo(&self, hash: &Hash256, height: u64, undo: &Arc<Undo>) -> Result<(), BackingError>;
    fn get_undo(&self, hash: &Hash256) -> Result<Arc<Undo>, BackingError>;
    /// Nonblocks and undo data at heights >= this value are guaranteed to be
    /// available; older ones may have been pruned.
    fn available_from(&self) -> u64;
    /// One entry of the committed UTXO set (changes not yet flushed live in
    /// the chain's overlay, not here).
    fn get_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, BackingError>;
    /// Several committed UTXO entries at once (one read transaction in the
    /// disk store). Same order as `ops`.
    fn get_utxos(&self, ops: &[OutPoint]) -> Result<Vec<Option<UtxoEntry>>, BackingError> {
        ops.iter().map(|o| self.get_utxo(o)).collect()
    }
    /// The active-chain hash at `height` as stored (only stores that keep one; others `None`).
    /// Lets the chain keep just a window of recent hashes in memory.
    fn active_hash(&self, _height: u64) -> Result<Option<Hash256>, BackingError> {
        Ok(None)
    }
    /// True if `active_hash` answers for every committed height (so old hashes may be dropped from memory).
    fn keeps_active_hashes(&self) -> bool {
        false
    }
    /// The whole committed UTXO set (audits and tests; slow on long chains).
    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError>;
    /// Committed unspent outputs paying `lock`. The default walks the whole set; the disk
    /// store keeps an address index and reads only the matching rows.
    fn utxos_by_lock(&self, lock: &Hash256) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        Ok(self.all_utxos()?.into_iter().filter(|(_, e)| e.out.lock == *lock).collect())
    }
}

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum BackingError {
    #[error("data was pruned")]
    Pruned,
    #[error("storage failure: {0}")]
    Failed(String),
}

/// Everything in RAM; used by tests and tools that need no persistence.
#[derive(Default)]
pub struct MemoryBacking {
    entries: RwLock<HashMap<Hash256, EntryData>>,
    nonblocks: RwLock<HashMap<Hash256, Arc<Nonblock>>>,
    undos: RwLock<HashMap<Hash256, Arc<Undo>>>,
}

impl Backing for MemoryBacking {
    fn put_nonblock(&self, hash: &Hash256, entry: &EntryData, nb: &Arc<Nonblock>) -> Result<(), BackingError> {
        self.entries.write().expect("lock").insert(*hash, *entry);
        self.nonblocks.write().expect("lock").insert(*hash, nb.clone());
        Ok(())
    }
    fn get_entry(&self, hash: &Hash256) -> Result<Option<EntryData>, BackingError> {
        Ok(self.entries.read().expect("lock").get(hash).copied())
    }
    fn mark_invalid(&self, hash: &Hash256) -> Result<(), BackingError> {
        if let Some(e) = self.entries.write().expect("lock").get_mut(hash) {
            e.invalid = true;
        }
        Ok(())
    }
    fn get_nonblock(&self, hash: &Hash256) -> Result<Arc<Nonblock>, BackingError> {
        self.nonblocks.read().expect("lock").get(hash).cloned().ok_or_else(|| BackingError::Failed("missing nonblock".into()))
    }
    fn put_undo(&self, hash: &Hash256, _height: u64, undo: &Arc<Undo>) -> Result<(), BackingError> {
        self.undos.write().expect("lock").insert(*hash, undo.clone());
        Ok(())
    }
    fn get_undo(&self, hash: &Hash256) -> Result<Arc<Undo>, BackingError> {
        self.undos.read().expect("lock").get(hash).cloned().ok_or_else(|| BackingError::Failed("missing undo".into()))
    }
    fn available_from(&self) -> u64 {
        0
    }
    fn get_utxo(&self, _op: &OutPoint) -> Result<Option<UtxoEntry>, BackingError> {
        Ok(None) // the chain's overlay holds the whole set in memory mode
    }
    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        Ok(Vec::new())
    }
}

/// Rough in-memory cost of one cached UTXO entry (key, value, bookkeeping).
const UTXO_CACHE_ENTRY_BYTES: usize = 128;
const DEFAULT_UTXO_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("reorganization is deeper than the pruned data allows")]
    TooDeep,
    #[error(transparent)]
    Backing(#[from] BackingError),
    #[error("parent nonblock unknown")]
    Orphan,
    #[error("nonblock is known to be invalid")]
    KnownInvalid,
    #[error("parent nonblock is invalid")]
    InvalidParent,
    #[error("wrong difficulty bits")]
    BadBits,
    #[error("proof of work invalid")]
    BadPow,
    #[error("timestamp too early (not above median time past)")]
    TimeTooOld,
    #[error("timestamp too far in the future")]
    TimeTooNew,
    #[error("timestamp violates time-warp rule")]
    TimeWarp,
    #[error("nonblock too large")]
    TooLarge,
    #[error("merkle root mismatch")]
    BadMerkle,
    #[error("first transaction must be the only coinbase")]
    BadCoinbasePlacement,
    #[error("coinbase height wrong")]
    BadCoinbaseHeight,
    #[error("coinbase pays more than subsidy plus fees")]
    CoinbaseTooRich,
    #[error("duplicate transaction in nonblock")]
    DuplicateTx,
    #[error("transaction not final at this height")]
    NotFinal,
    #[error("input missing or already spent")]
    MissingInput,
    #[error("coinbase output not mature")]
    Immature,
    #[error("public key does not match output lock")]
    WrongLock,
    #[error("secret does not match the hash lock")]
    BadPreimage,
    #[error("time lock of the spent coin not reached")]
    TimeLocked,
    #[error("invalid signature")]
    BadSignature,
    #[error("outputs exceed inputs")]
    Overspend,
    #[error("amount overflow")]
    Overflow,
    #[error("nonblock version is older than this network accepts")]
    BadVersion,
    #[error("branch carries too little work to be worth storing")]
    LowWork,
    #[error("conflicts with a checkpoint of the real chain")]
    Checkpoint,
    #[error("parameters would issue more than MAX_MONEY")]
    BadParams,
    #[error("stored chain data is inconsistent")]
    Inconsistent,
    #[error("invalid genesis")]
    BadGenesis,
    #[error(transparent)]
    Tx(#[from] TxError),
}

/// What `accept_nonblock` did with a valid nonblock.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nonblock was already in the tree.
    AlreadyKnown,
    /// Stored on a branch with less (or equal) work; active chain unchanged.
    SideBranch,
    /// Extended the active chain by one nonblock.
    Extended,
    /// Switched to a heavier branch.
    Reorg { disconnected: usize, connected: usize },
}

/// What the tree remembers about each nonblock: only what ancestor walks,
/// median time, retargeting and chain selection need. The tree is stored in the
/// backing store (the database, for a node); the chain asks for entries on
/// demand and keeps only the tip's entry and the active-chain hash list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryData {
    pub prev: Hash256,
    pub time: u64,
    pub bits: u32,
    /// Header version (carries upgrade votes).
    pub version: u32,
    pub height: u64,
    /// Cumulative work up to and including this nonblock.
    pub work: Work,
    pub invalid: bool,
}

/// The few header fields the chain keeps in memory for the tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderInfo {
    pub prev: Hash256,
    pub time: u64,
    pub bits: u32,
    pub height: u64,
}

/// Everything needed to exactly reverse one connected nonblock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Undo {
    /// Outputs from the UTXO set that this nonblock consumed.
    pub spent: Vec<(OutPoint, UtxoEntry)>,
    /// Outputs this nonblock added to the UTXO set (still unspent at its end).
    pub created: Vec<(OutPoint, UtxoEntry)>,
}

/// State transitions, in order, for a persistence layer to mirror on disk.
#[derive(Clone, Debug)]
pub enum ChainEvent {
    /// A new valid-header nonblock entered the tree.
    Inserted(Hash256),
    /// The nonblock became the tip; `undo` is its full UTXO diff.
    Connected { hash: Hash256, height: u64, undo: Undo },
    /// The tip was removed (its UTXO diff has been reversed).
    Disconnected { hash: Hash256, height: u64, undo: Undo },
    /// The nonblock failed full validation and is permanently invalid.
    Invalidated(Hash256),
}

/// Recent active-chain hashes kept in memory (about 70 days of nonblocks, 320 KB).
pub const ACTIVE_WINDOW: usize = 10_000;

/// How far, in nonblocks at the tip's difficulty, a side branch may trail the tip and still
/// be stored (Bitcoin Core uses the same day's worth, 144). Anything weaker is refused
/// unless a chain of headers with enough work vouches for it; see `approve`.
pub const ANTI_DOS_NONBLOCKS: u32 = 144;
/// Most vouched-for hashes remembered at once (32 bytes each, about 6 MB).
pub const MAX_APPROVED: usize = 200_000;

pub struct Chain {
    pub params: Params,
    /// `active[i]` is the hash of the active nonblock at height `base + i`: a window of
    /// the newest hashes (32 bytes each). Older heights are read from the backing store, so
    /// memory no longer grows with the chain. A reorganisation deeper than the window is
    /// refused (`TooDeep`).
    active: Vec<Hash256>,
    /// Height of `active[0]`.
    base: u64,
    /// How many recent hashes to keep (the list is trimmed back to this once it doubles).
    window: usize,
    /// Entry of the current tip (kept so `tip()` and chain selection never wait on I/O).
    tip: EntryData,
    nonblock_count: u64,
    /// UTXO changes not yet flushed to the backing store (`None` = spent).
    /// In memory mode this is the whole set.
    overlay: HashMap<OutPoint, Option<UtxoEntry>>,
    /// Clean entries read from (or flushed to) the backing store.
    ucache: Mutex<Lru<OutPoint, UtxoEntry>>,
    utxo_count: u64,
    backing: Arc<dyn Backing>,
    events: Vec<ChainEvent>,
    /// Nonblocks that a validated chain of headers with enough work leads through: they may
    /// be stored even while their own branch is still weak. Oldest first in `approved_order`.
    approved: HashSet<Hash256>,
    approved_order: VecDeque<Hash256>,
    /// The anti-DoS work floor is on (off only while replaying data already accepted once).
    anti_dos: bool,
    /// Nonblocks on a checked chain of headers leading to `params.assume_valid`: their
    /// signatures are not re-checked (everything else is).
    assumed: HashSet<Hash256>,
    /// Upgrade vote results per (deployment, last hash of the period before), computed
    /// once. Keyed by the whole deployment, not just its bit: a bit may be used again by
    /// a later deployment with other heights, and must not inherit the old result.
    deploy_cache: Mutex<HashMap<(DeployKey, Hash256), DeploymentState>>,
    /// Lowest height of a nonblock marked invalid while this chain was open (`u64::MAX`:
    /// none; 0 after a restart, when older marks may exist on disk). Above it, a new
    /// nonblock or header is checked for an invalid ancestor, not just an invalid parent.
    lowest_invalid: u64,
    /// Side-branch hashes already found to have no invalid ancestor (forgotten whenever a
    /// nonblock is marked invalid), so a long branch is walked once, not once per header.
    clean_ancestry: Mutex<Lru<Hash256, ()>>,
}

/// Everything that identifies a deployment: name, bit, start, timeout, threshold.
type DeployKey = (&'static str, u8, u64, u64, u64);

fn deploy_key(d: &Deployment) -> DeployKey {
    (d.name, d.bit, d.start, d.timeout, d.threshold)
}

/// How many side-branch hashes `clean_ancestry` remembers.
const CLEAN_ANCESTRY_CAP: usize = 200_000;

/// Where a voted rule change stands (BIP 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeploymentState {
    /// Voting has not begun.
    Defined,
    /// Miners vote by setting the bit.
    Started,
    /// Enough votes in one period: active from the next period on.
    LockedIn,
    Active,
    /// Not enough votes before the timeout.
    Failed,
}

impl Chain {
    pub fn new(params: Params, genesis: &Nonblock, now: u64) -> Result<Self, ChainError> {
        Self::with_backing(params, genesis, now, Arc::new(MemoryBacking::default()))
    }

    pub fn with_backing(params: Params, genesis: &Nonblock, now: u64, backing: Arc<dyn Backing>) -> Result<Self, ChainError> {
        if params.total_supply() > u128::from(MAX_MONEY) {
            return Err(ChainError::BadParams);
        }
        let h = &genesis.header;
        if h.prev != [0; 32] || h.bits != params.genesis_bits || !h.pow_valid() {
            return Err(ChainError::BadGenesis);
        }
        let genesis_entry = EntryData { prev: h.prev, time: h.time, bits: h.bits, version: h.version, height: 0, work: Work::of_bits(h.bits), invalid: false };
        let mut chain = Chain {
            params,
            active: Vec::new(),
            base: 0,
            window: ACTIVE_WINDOW,
            tip: genesis_entry,
            nonblock_count: 0,
            overlay: HashMap::new(),
            ucache: Mutex::new(Lru::new(DEFAULT_UTXO_CACHE_BYTES)),
            utxo_count: 0,
            backing,
            events: Vec::new(),
            approved: HashSet::new(),
            approved_order: VecDeque::new(),
            anti_dos: true,
            assumed: HashSet::new(),
            deploy_cache: Mutex::new(HashMap::new()),
            lowest_invalid: u64::MAX,
            clean_ancestry: Mutex::new(Lru::new(CLEAN_ANCESTRY_CAP)),
        };
        let _ = now;
        chain.check_structure(genesis, 0).map_err(|_| ChainError::BadGenesis)?;
        let hash = h.hash();
        chain.backing.put_nonblock(&hash, &genesis_entry, &Arc::new(genesis.clone()))?;
        chain.events.push(ChainEvent::Inserted(hash));
        chain.nonblock_count += 1;
        chain.connect_active(hash).map_err(|_| ChainError::BadGenesis)?;
        Ok(chain)
    }

    // ───────────── persistence support ─────────────

    /// Drain the transitions made since the last call.
    pub fn take_events(&mut self) -> Vec<ChainEvent> {
        std::mem::take(&mut self.events)
    }

    /// The tree entry of any known nonblock (read from the backing store).
    pub fn entry(&self, hash: &Hash256) -> Result<Option<EntryData>, ChainError> {
        Ok(self.backing.get_entry(hash)?)
    }
    fn entry_req(&self, hash: &Hash256) -> Result<EntryData, ChainError> {
        self.entry(hash)?.ok_or(ChainError::Inconsistent)
    }
    pub fn height_of(&self, hash: &Hash256) -> Option<u64> {
        self.entry(hash).ok().flatten().map(|e| e.height)
    }
    pub fn is_invalid(&self, hash: &Hash256) -> bool {
        self.entry(hash).ok().flatten().is_some_and(|e| e.invalid)
    }
    /// Set the byte budget of the UTXO read cache.
    pub fn set_utxo_cache_bytes(&mut self, bytes: usize) {
        self.ucache.lock().expect("lock").set_capacity(bytes);
    }

    /// `(entries, bytes)` currently in the UTXO read cache.
    pub fn utxo_cache_info(&self) -> (usize, usize) {
        let c = self.ucache.lock().expect("lock");
        (c.len(), c.bytes())
    }

    /// The storage layer calls this after it committed the pending events:
    /// the overlay becomes clean cache entries.
    pub fn utxo_flushed(&mut self) {
        let mut cache = self.ucache.lock().expect("lock");
        for (op, v) in self.overlay.drain() {
            match v {
                Some(e) => cache.put(op, e, UTXO_CACHE_ENTRY_BYTES),
                None => cache.remove(&op),
            }
        }
    }

    /// Look an output up: pending changes, then cache, then the backing store.
    /// No lock is held while reading from the store.
    fn utxo_get(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, ChainError> {
        if let Some(v) = self.overlay.get(op) {
            return Ok(v.clone());
        }
        let hit = self.ucache.lock().expect("lock").get(op);
        if hit.is_some() {
            return Ok(hit);
        }
        let found = self.backing.get_utxo(op)?;
        if let Some(e) = &found {
            self.ucache.lock().expect("lock").put(*op, e.clone(), UTXO_CACHE_ENTRY_BYTES);
        }
        Ok(found)
    }

    /// The full UTXO set (committed plus pending). Slow; for audits and tests.
    pub fn utxo_entries(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        let mut all: HashMap<OutPoint, UtxoEntry> = self.backing.all_utxos()?.into_iter().collect();
        for (op, v) in &self.overlay {
            match v {
                Some(e) => {
                    all.insert(*op, e.clone());
                }
                None => {
                    all.remove(op);
                }
            }
        }
        Ok(all.into_iter().collect())
    }

    /// Unspent outputs paying any of `locks` (committed plus pending), in outpoint order.
    /// On a disk-backed chain this reads the address index, so the cost grows with what those
    /// addresses hold, not with the size of the UTXO set.
    pub fn utxos_for(&self, locks: &[Hash256]) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        let wanted: HashSet<&Hash256> = locks.iter().collect();
        let mut found: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        for lock in &wanted {
            found.extend(self.backing.utxos_by_lock(lock)?);
        }
        // Changes not flushed yet (in memory mode: the whole set).
        for (op, v) in &self.overlay {
            match v {
                Some(e) if wanted.contains(&e.out.lock) => {
                    found.insert(*op, e.clone());
                }
                Some(_) => {}
                None => {
                    found.remove(op);
                }
            }
        }
        let mut all: Vec<_> = found.into_iter().collect();
        all.sort_by_key(|(op, _)| (op.txid, op.vout));
        Ok(all)
    }

    /// Rebuild a chain from the stored active-chain hash list. Nothing else of
    /// the tree is read: entries stay in the backing store. Checks that the list
    /// is internally consistent at its tip and trusts the stored UTXO set, which
    /// the storage layer keeps atomic with the best-tip pointer.
    pub fn restore(params: Params, active: Vec<Hash256>, base: u64, utxo_count: u64, nonblock_count: u64, backing: Arc<dyn Backing>) -> Result<Self, ChainError> {
        if params.total_supply() > u128::from(MAX_MONEY) {
            return Err(ChainError::BadParams);
        }
        let best = *active.last().ok_or(ChainError::Inconsistent)?;
        let tip = backing.get_entry(&best)?.ok_or(ChainError::Inconsistent)?;
        if tip.invalid || tip.height != base + active.len() as u64 - 1 {
            return Err(ChainError::Inconsistent);
        }
        // Spot-check that the newest links of the list really are a chain.
        let from = active.len().saturating_sub(64).max(1);
        for i in from..active.len() {
            let e = backing.get_entry(&active[i])?.ok_or(ChainError::Inconsistent)?;
            if e.prev != active[i - 1] || e.height != base + i as u64 || e.invalid {
                return Err(ChainError::Inconsistent);
            }
        }
        Ok(Chain {
            params,
            active,
            base,
            window: ACTIVE_WINDOW,
            tip,
            nonblock_count,
            overlay: HashMap::new(),
            ucache: Mutex::new(Lru::new(DEFAULT_UTXO_CACHE_BYTES)),
            utxo_count,
            backing,
            events: Vec::new(),
            approved: HashSet::new(),
            approved_order: VecDeque::new(),
            anti_dos: true,
            assumed: HashSet::new(),
            deploy_cache: Mutex::new(HashMap::new()),
            // Marks from an earlier run may be on disk: check every side branch.
            lowest_invalid: 0,
            clean_ancestry: Mutex::new(Lru::new(CLEAN_ANCESTRY_CAP)),
        })
    }

    // ───────────── read access ─────────────

    pub fn height(&self) -> u64 {
        self.base + self.active.len() as u64 - 1
    }
    /// Keep this many recent hashes in memory (at least 2; only has an effect on stores that
    /// can answer for older heights).
    pub fn set_active_window(&mut self, n: usize) {
        self.window = n.max(2);
    }
    /// Height of the oldest active hash held in memory.
    pub fn window_base(&self) -> u64 {
        self.base
    }
    pub fn tip_hash(&self) -> Hash256 {
        *self.active.last().expect("genesis always present")
    }
    pub fn tip(&self) -> HeaderInfo {
        let e = &self.tip;
        HeaderInfo { prev: e.prev, time: e.time, bits: e.bits, height: e.height }
    }
    pub fn tip_work(&self) -> Work {
        self.tip.work
    }
    /// Bytes of heap the chain keeps per nonblock: the active-chain hash list.
    pub const fn resident_bytes_per_nonblock() -> usize {
        std::mem::size_of::<Hash256>()
    }
    pub fn hash_at(&self, height: u64) -> Option<Hash256> {
        self.active_at(height).ok().flatten()
    }
    /// The active hash at `height`: from the window, else from the backing store.
    fn active_at(&self, height: u64) -> Result<Option<Hash256>, ChainError> {
        if height >= self.base {
            return Ok(self.active.get(usize::try_from(height - self.base).map_err(|_| ChainError::Inconsistent)?).copied());
        }
        Ok(self.backing.active_hash(height)?)
    }
    pub fn nonblock(&self, hash: &Hash256) -> Option<Arc<Nonblock>> {
        self.backing.get_nonblock(hash).ok()
    }
    pub fn is_active(&self, hash: &Hash256) -> bool {
        self.is_active_checked(hash).unwrap_or(false)
    }
    fn is_active_checked(&self, hash: &Hash256) -> Result<bool, ChainError> {
        match self.entry(hash)? {
            Some(e) => Ok(self.active_at(e.height)?.as_ref() == Some(hash)),
            None => Ok(false),
        }
    }
    pub fn utxo(&self, op: &OutPoint) -> Option<UtxoEntry> {
        self.utxo_get(op).ok().flatten()
    }
    pub fn utxo_count(&self) -> u64 {
        self.utxo_count
    }
    /// Number of nonblocks in the tree (all branches).
    pub fn nonblock_count(&self) -> u64 {
        self.nonblock_count
    }

    // ───────────── tree helpers ─────────────

    /// An entry from `extra` (headers seen but not stored yet) or else from the tree.
    fn entry_in(&self, extra: &HashMap<Hash256, EntryData>, hash: &Hash256) -> Result<Option<EntryData>, ChainError> {
        match extra.get(hash) {
            Some(e) => Ok(Some(*e)),
            None => self.entry(hash),
        }
    }

    fn entry_req_in(&self, extra: &HashMap<Hash256, EntryData>, hash: &Hash256) -> Result<EntryData, ChainError> {
        self.entry_in(extra, hash)?.ok_or(ChainError::Inconsistent)
    }

    fn ancestor(&self, extra: &HashMap<Hash256, EntryData>, mut hash: Hash256, height: u64) -> Result<Hash256, ChainError> {
        loop {
            let e = self.entry_req_in(extra, &hash)?;
            if e.height == height {
                return Ok(hash);
            }
            if !extra.contains_key(&hash) && self.active_at(e.height)? == Some(hash) {
                return self.active_at(height)?.ok_or(ChainError::Inconsistent);
            }
            hash = e.prev;
        }
    }

    pub fn median_time_past(&self, parent: &Hash256) -> Result<u64, ChainError> {
        self.median_time_past_in(&HashMap::new(), parent)
    }

    fn median_time_past_in(&self, extra: &HashMap<Hash256, EntryData>, parent: &Hash256) -> Result<u64, ChainError> {
        let mut times = Vec::new();
        let mut cur = *parent;
        while times.len() < self.params.median_time_window {
            let e = self.entry_req_in(extra, &cur)?;
            times.push(e.time);
            if e.height == 0 {
                break;
            }
            cur = e.prev;
        }
        times.sort_unstable();
        Ok(times[times.len() / 2])
    }

    /// Required `bits` for a nonblock whose parent is `parent`.
    pub fn next_bits(&self, parent: &Hash256) -> Result<u32, ChainError> {
        self.next_bits_in(&HashMap::new(), parent)
    }

    fn next_bits_in(&self, extra: &HashMap<Hash256, EntryData>, parent: &Hash256) -> Result<u32, ChainError> {
        let p = &self.params;
        let pe = self.entry_in(extra, parent)?.ok_or(ChainError::Orphan)?;
        let height = pe.height + 1;
        if !height.is_multiple_of(p.retarget_interval) {
            return Ok(pe.bits);
        }
        let first = self.entry_req_in(extra, &self.ancestor(extra, *parent, height - p.retarget_interval)?)?;
        retarget(p, pe.bits, first.time, pe.time).ok_or(ChainError::BadBits)
    }

    // ───────────── anti-DoS work floor ─────────────

    /// The least cumulative work a nonblock needs to be stored without a voucher: the
    /// tip's work less `ANTI_DOS_NONBLOCKS` nonblocks at the tip's difficulty, and never
    /// below `params.min_chain_work`. Below it a branch is either ancient history or
    /// cheap junk mined at an old, easy difficulty to fill everyone's disk.
    pub fn anti_dos_work(&self) -> Work {
        let slack = Work::of_bits(self.tip.bits).to_biguint() * ANTI_DOS_NONBLOCKS;
        let tip = self.tip.work.to_biguint();
        let floor = if tip > slack { Work::from_biguint(&(tip - slack)) } else { Work::ZERO };
        floor.max(self.params.min_chain_work)
    }

    /// Vouch for nonblocks on a chain of headers that `check_headers` passed and whose last
    /// header reaches `anti_dos_work`: their bodies may be stored even though their own
    /// branch is still weak. The oldest vouchers are forgotten past `MAX_APPROVED`.
    pub fn approve(&mut self, hashes: impl IntoIterator<Item = Hash256>) {
        for h in hashes {
            if self.approved.insert(h) {
                self.approved_order.push_back(h);
                if self.approved_order.len() > MAX_APPROVED
                    && let Some(old) = self.approved_order.pop_front()
                {
                    self.approved.remove(&old);
                }
            }
        }
    }

    /// Nonblocks on a checked chain of headers that leads to `params.assume_valid`: their
    /// signatures need not be checked again when they connect.
    pub fn assume_valid(&mut self, hashes: impl IntoIterator<Item = Hash256>) {
        for h in hashes {
            if self.assumed.len() < MAX_APPROVED {
                self.assumed.insert(h);
            }
        }
    }

    /// A new nonblock (or header) at `height` with `hash`: it must match a checkpoint at that
    /// height, and may not fork below the last checkpoint once we have it.
    fn check_checkpoint(&self, hash: &Hash256, height: u64) -> Result<(), ChainError> {
        let cps = &self.params.checkpoints;
        if cps.iter().any(|(h, c)| *h == height && c != hash) {
            return Err(ChainError::Checkpoint);
        }
        if let Some((last, c)) = cps.iter().max_by_key(|(h, _)| *h)
            && height <= *last
            && self.active_at(*last)? == Some(*c)
            && self.active_at(height)? != Some(*hash)
        {
            return Err(ChainError::Checkpoint);
        }
        Ok(())
    }

    // ───────────── upgrade votes (BIP 9 by height) ─────────────

    /// State of deployment `d` for a nonblock whose parent is `parent`. Counted per retarget
    /// period: the votes of one period decide the state of the next.
    pub fn deployment_state(&self, d: &Deployment, parent: &Hash256) -> Result<DeploymentState, ChainError> {
        self.deployment_state_in(&HashMap::new(), d, parent)
    }

    fn deployment_state_in(&self, extra: &HashMap<Hash256, EntryData>, d: &Deployment, parent: &Hash256) -> Result<DeploymentState, ChainError> {
        let period = self.params.retarget_interval;
        let pe = self.entry_in(extra, parent)?.ok_or(ChainError::Orphan)?;
        let height = pe.height + 1;
        // Walk back period by period to a known state, then forward.
        let mut todo: Vec<(u64, Hash256)> = Vec::new();
        let mut k = height / period;
        let mut state = DeploymentState::Defined;
        while k > 0 {
            let last = self.ancestor(extra, *parent, k * period - 1)?;
            if let Some(s) = self.deploy_cache.lock().expect("cache").get(&(deploy_key(d), last)) {
                state = *s;
                break;
            }
            todo.push((k, last));
            k -= 1;
        }
        for (k, last) in todo.into_iter().rev() {
            let start = k * period;
            state = match state {
                DeploymentState::Defined if start >= d.timeout => DeploymentState::Failed,
                DeploymentState::Defined if start >= d.start => DeploymentState::Started,
                DeploymentState::Started => {
                    let mut votes = 0;
                    let mut cur = last;
                    for _ in 0..period {
                        let e = self.entry_req_in(extra, &cur)?;
                        votes += u64::from(d.signals(e.version));
                        cur = e.prev;
                    }
                    if votes >= d.threshold {
                        DeploymentState::LockedIn
                    } else if start >= d.timeout {
                        DeploymentState::Failed
                    } else {
                        DeploymentState::Started
                    }
                }
                DeploymentState::LockedIn => DeploymentState::Active,
                s => s,
            };
            self.deploy_cache.lock().expect("cache").insert((deploy_key(d), last), state);
        }
        Ok(state)
    }

    /// Is the deployment called `name` in force for the next nonblock on the tip?
    pub fn deployment_active(&self, name: &str) -> bool {
        self.params.deployments.iter().find(|d| d.name == name).is_some_and(|d| self.deployment_state(d, &self.tip_hash()) == Ok(DeploymentState::Active))
    }

    /// Header version a miner should use for the next nonblock: the vote bits of every
    /// deployment that is being voted on (this software supports all it knows).
    pub fn next_version(&self) -> u32 {
        let tip = self.tip_hash();
        let mut v = crate::params::VERSIONBITS_TOP;
        for d in &self.params.deployments {
            if matches!(self.deployment_state(d, &tip), Ok(DeploymentState::Started | DeploymentState::LockedIn)) {
                v |= 1 << d.bit;
            }
        }
        v
    }

    /// How many of the last `window` nonblocks vote for an upgrade this software does not
    /// know: a sign that a newer version is out.
    pub fn unknown_votes(&self, window: u64) -> u64 {
        let known: u32 = self.params.deployments.iter().fold(0, |m, d| m | (1 << d.bit));
        let mut n = 0;
        let mut cur = self.tip_hash();
        for _ in 0..window.min(self.height() + 1) {
            let Ok(e) = self.entry_req(&cur) else { break };
            if e.version & VERSIONBITS_MASK == VERSIONBITS_TOP && (e.version & !VERSIONBITS_MASK & !known) != 0 {
                n += 1;
            }
            if e.height == 0 {
                break;
            }
            cur = e.prev;
        }
        n
    }

    /// Turn the work floor off while replaying nonblocks this node already accepted once
    /// (a reindex): they arrive in file order, so a branch that later won can come in
    /// while it was still the weaker one.
    pub fn set_anti_dos(&mut self, on: bool) {
        self.anti_dos = on;
    }

    /// Check a run of headers whose bodies are not here yet (headers-first sync) by every
    /// header rule, in context: each links to the one before, the first to a stored entry
    /// or to one in `seen`; required bits, proof of work, version, median time past, the
    /// future limit and the time-warp rule. Headers already stored are taken as they are.
    /// New ones are added to `seen` (so the next run from the same peer can build on them;
    /// after an error it may hold the valid prefix). Returns every header's entry, in order.
    /// True if `hash` or a nonblock below it on its side branch is marked invalid.
    /// Only the direct parent used to be checked, so after one child of an invalid
    /// nonblock had been tried, its siblings could still collect descendants, each
    /// costing a full reorganisation to find invalid again. Stops at the active chain
    /// (valid by definition), below the lowest invalid height, or at a hash already
    /// found clean.
    fn has_invalid_ancestor(&self, extra: &HashMap<Hash256, EntryData>, hash: &Hash256) -> Result<bool, ChainError> {
        if self.lowest_invalid == u64::MAX {
            return Ok(false);
        }
        let mut walked = Vec::new();
        let mut cur = *hash;
        while let Some(e) = self.entry_in(extra, &cur)? {
            if e.invalid {
                return Ok(true);
            }
            if e.height < self.lowest_invalid || e.height <= self.height() && self.is_active_checked(&cur)? {
                break;
            }
            if self.clean_ancestry.lock().expect("ancestry cache").get(&cur).is_some() {
                break;
            }
            walked.push(cur);
            if e.height == 0 {
                break;
            }
            cur = e.prev;
        }
        let mut clean = self.clean_ancestry.lock().expect("ancestry cache");
        for h in walked {
            clean.put(h, (), 1);
        }
        Ok(false)
    }

    pub fn check_headers(&self, headers: &[NonblockHeader], seen: &mut HashMap<Hash256, EntryData>, now: u64) -> Result<Vec<(Hash256, EntryData)>, ChainError> {
        let mut out = Vec::with_capacity(headers.len());
        let Some(first) = headers.first() else { return Ok(out) };
        let mut prev = first.prev;
        for h in headers {
            if h.prev != prev {
                return Err(ChainError::Orphan);
            }
            let hash = h.hash();
            if let Some(e) = self.entry(&hash)? {
                if e.invalid {
                    return Err(ChainError::KnownInvalid);
                }
                out.push((hash, e));
                prev = hash;
                continue;
            }
            let parent = self.entry_in(seen, &h.prev)?.ok_or(ChainError::Orphan)?;
            if parent.invalid || self.has_invalid_ancestor(seen, &h.prev)? {
                return Err(ChainError::InvalidParent);
            }
            let height = parent.height + 1;
            self.check_checkpoint(&hash, height)?;
            self.check_header_in(seen, h, height, now, true)?;
            let e = EntryData { prev: h.prev, time: h.time, bits: h.bits, version: h.version, height, work: parent.work.saturating_add(Work::of_bits(h.bits)), invalid: false };
            seen.insert(hash, e);
            out.push((hash, e));
            prev = hash;
        }
        Ok(out)
    }

    // ───────────── validation ─────────────

    fn check_header(&self, h: &NonblockHeader, height: u64, now: u64, check_pow: bool) -> Result<(), ChainError> {
        self.check_header_in(&HashMap::new(), h, height, now, check_pow)
    }

    fn check_header_in(&self, extra: &HashMap<Hash256, EntryData>, h: &NonblockHeader, height: u64, now: u64, check_pow: bool) -> Result<(), ChainError> {
        let p = &self.params;
        // Older versions are refused; newer ones are left open for future upgrades.
        if h.version < Nonblock::VERSION {
            return Err(ChainError::BadVersion);
        }
        if h.bits != self.next_bits_in(extra, &h.prev)? {
            return Err(ChainError::BadBits);
        }
        let target = bits_to_target(h.bits).ok_or(ChainError::BadBits)?;
        if target > bits_to_target(p.pow_limit_bits).ok_or(ChainError::BadBits)? || (check_pow && !hash_meets_target(&h.hash(), &target)) {
            return Err(ChainError::BadPow);
        }
        if h.time <= self.median_time_past_in(extra, &h.prev)? {
            return Err(ChainError::TimeTooOld);
        }
        if h.time > now.saturating_add(p.max_future_secs) {
            return Err(ChainError::TimeTooNew);
        }
        let parent_time = self.entry_req_in(extra, &h.prev)?.time;
        if height.is_multiple_of(p.retarget_interval) && h.time.saturating_add(p.max_timewarp_secs) < parent_time {
            return Err(ChainError::TimeWarp);
        }
        Ok(())
    }

    /// State-independent nonblock checks.
    fn check_structure(&self, nonblock: &Nonblock, height: u64) -> Result<(), ChainError> {
        if nonblock.encode().len() > self.params.max_nonblock_bytes {
            return Err(ChainError::TooLarge);
        }
        if nonblock.txs.is_empty() || !nonblock.txs[0].is_coinbase() || nonblock.txs[1..].iter().any(Transaction::is_coinbase) {
            return Err(ChainError::BadCoinbasePlacement);
        }
        if nonblock.compute_merkle_root() != Some(nonblock.header.merkle_root) {
            return Err(ChainError::BadMerkle);
        }
        let mut ids = HashSet::new();
        // Median time past of the parent, read only if a time-based lock needs it.
        let mut mtp = None;
        for tx in &nonblock.txs {
            tx.check()?;
            if !ids.insert(tx.txid()) {
                return Err(ChainError::DuplicateTx);
            }
            if tx.lock_time >= crate::policy::LOCKTIME_THRESHOLD && mtp.is_none() {
                mtp = Some(self.median_time_past(&nonblock.header.prev)?);
            }
            if !is_final(tx.lock_time, height, mtp.unwrap_or(0)) {
                return Err(ChainError::NotFinal);
            }
        }
        if nonblock.txs[0].coinbase_height()? != height {
            return Err(ChainError::BadCoinbaseHeight);
        }
        Ok(())
    }

    // ───────────── connect / disconnect ─────────────

    /// Fetch every UTXO a nonblock will spend that is not already at hand, in
    /// ONE batched read, so validation never stalls on per-input disk reads.
    fn prefetch_inputs(&self, nonblock: &Nonblock, txids: &[Hash256]) -> Result<HashMap<OutPoint, UtxoEntry>, ChainError> {
        let in_block: HashSet<&Hash256> = txids.iter().collect();
        let mut wanted = Vec::new();
        let mut seen = HashSet::new();
        for tx in nonblock.txs.iter().skip(1) {
            for input in &tx.inputs {
                let op = input.prevout;
                if in_block.contains(&op.txid) || !seen.insert(op) || self.overlay.contains_key(&op) {
                    continue;
                }
                if self.ucache.lock().expect("lock").get(&op).is_none() {
                    wanted.push(op);
                }
            }
        }
        let mut found = HashMap::with_capacity(wanted.len());
        if wanted.is_empty() {
            return Ok(found);
        }
        let got = self.backing.get_utxos(&wanted)?;
        let mut cache = self.ucache.lock().expect("lock");
        for (op, e) in wanted.into_iter().zip(got) {
            if let Some(e) = e {
                cache.put(op, e.clone(), UTXO_CACHE_ENTRY_BYTES);
                found.insert(op, e);
            }
        }
        Ok(found)
    }

    /// Check all queued signatures; spread over threads when there are many.
    /// Order of error reporting differs from a strictly serial pass (a bad
    /// signature is reported after the structural checks), the verdict does not.
    fn verify_signatures(&self, nonblock: &Nonblock, jobs: &[(usize, usize)], amounts: &[Vec<u64>]) -> bool {
        const PARALLEL_MIN: usize = 32;
        let chain_id = self.params.chain_id;
        // The input-independent part of each transaction's signature hash, once.
        let mut parts: Vec<Option<crate::tx::SighashParts>> = vec![None; nonblock.txs.len()];
        for &(t, _) in jobs {
            if amounts[t].len() != nonblock.txs[t].inputs.len() {
                return false;
            }
            if parts[t].is_none() {
                parts[t] = Some(nonblock.txs[t].sighash_parts(&amounts[t]));
            }
        }
        let parts = &parts;
        let verify = move |t: usize, i: usize| parts[t].as_ref().is_some_and(|p| nonblock.txs[t].verify_input_with(p, i, chain_id));
        if jobs.len() < PARALLEL_MIN {
            return jobs.iter().all(|&(t, i)| verify(t, i));
        }
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 16);
        let chunk = jobs.len().div_ceil(threads);
        let failed = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for part in jobs.chunks(chunk) {
                let failed = &failed;
                scope.spawn(move || {
                    for &(t, i) in part {
                        if failed.load(Ordering::Relaxed) {
                            return;
                        }
                        if !verify(t, i) {
                            failed.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                });
            }
        });
        !failed.load(Ordering::Relaxed)
    }

    /// Validate `hash` against the UTXO set (its parent must be the tip) and
    /// make it the new tip. Atomic: on error nothing has changed.
    fn connect_active(&mut self, hash: Hash256) -> Result<(), ChainError> {
        let entry = self.entry_req(&hash)?;
        let height = entry.height;
        let nonblock = self.backing.get_nonblock(&hash)?;
        debug_assert!(height == 0 || self.tip_hash() == nonblock.header.prev);
        let undo = Arc::new(self.evaluate(&nonblock, height)?);
        self.assumed.remove(&hash);
        self.backing.put_undo(&hash, height, &undo)?;
        for (op, _) in &undo.spent {
            self.overlay.insert(*op, None);
        }
        for (op, e) in &undo.created {
            self.overlay.insert(*op, Some(e.clone()));
        }
        self.utxo_count = self.utxo_count - undo.spent.len() as u64 + undo.created.len() as u64;
        self.events.push(ChainEvent::Connected { hash, height, undo: (*undo).clone() });
        self.active.push(hash);
        if self.backing.keeps_active_hashes() && self.active.len() > 2 * self.window {
            // The dropped hashes are far older than anything not yet committed.
            let drop = self.active.len() - self.window;
            self.active.drain(..drop);
            self.base += drop as u64;
        }
        self.tip = entry;
        Ok(())
    }

    /// Full state validation of a nonblock at `height` against the current UTXO
    /// state, without changing anything: returns the UTXO diff it would make.
    fn evaluate(&self, nonblock: &Nonblock, height: u64) -> Result<Undo, ChainError> {
        let txids: Vec<Hash256> = nonblock.txs.iter().map(Transaction::txid).collect();
        let prefetched = self.prefetch_inputs(nonblock, &txids)?;
        let p = &self.params;

        let mut created: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        // Outputs consumed from the committed set (go into the undo data) and
        // outputs created and spent inside this very nonblock (leave no trace).
        let mut spent_base: Vec<(OutPoint, UtxoEntry)> = Vec::new();
        let mut spent_inblock: Vec<OutPoint> = Vec::new();
        let mut spent_set: HashSet<OutPoint> = HashSet::new();
        let mut sig_jobs: Vec<(usize, usize)> = Vec::new();
        // Amounts each transaction's inputs spend: signatures commit to them.
        let mut amounts: Vec<Vec<u64>> = vec![Vec::new(); nonblock.txs.len()];
        let mut fees: u64 = 0;
        let mtp = if height == 0 { 0 } else { self.median_time_past(&nonblock.header.prev)? };

        for (n, tx) in nonblock.txs.iter().enumerate() {
            let txid = txids[n];
            if n > 0 {
                let mut input_sum: u64 = 0;
                for (idx, input) in tx.inputs.iter().enumerate() {
                    if spent_set.contains(&input.prevout) {
                        return Err(ChainError::MissingInput);
                    }
                    let (e, inblock) = match created.get(&input.prevout) {
                        Some(e) => (e.clone(), true),
                        None => match prefetched.get(&input.prevout) {
                            Some(e) => (e.clone(), false),
                            None => (self.utxo_get(&input.prevout)?.ok_or(ChainError::MissingInput)?, false),
                        },
                    };
                    if e.coinbase && height.saturating_sub(e.height) < p.coinbase_maturity {
                        return Err(ChainError::Immature);
                    }
                    input.check_spend(&e.out.lock, e.height, height, mtp).map_err(|err| match err {
                        SpendError::WrongLock => ChainError::WrongLock,
                        SpendError::BadPreimage => ChainError::BadPreimage,
                        SpendError::TimeLocked => ChainError::TimeLocked,
                    })?;
                    sig_jobs.push((n, idx));
                    amounts[n].push(e.out.value);
                    input_sum = input_sum.checked_add(e.out.value).ok_or(ChainError::Overflow)?;
                    if input_sum > MAX_MONEY {
                        return Err(ChainError::Overflow);
                    }
                    spent_set.insert(input.prevout);
                    if inblock {
                        spent_inblock.push(input.prevout);
                    } else {
                        spent_base.push((input.prevout, e));
                    }
                }
                let output_sum: u64 = tx.outputs.iter().map(|o| o.value).sum(); // bounded by check()
                let fee = input_sum.checked_sub(output_sum).ok_or(ChainError::Overspend)?;
                fees = fees.checked_add(fee).ok_or(ChainError::Overflow)?;
            }
            for (vout, out) in tx.outputs.iter().enumerate() {
                created.insert(OutPoint { txid, vout: vout as u32 }, UtxoEntry { out: *out, height, coinbase: n == 0 });
            }
        }

        if !self.assumed.contains(&nonblock.header.hash()) && !self.verify_signatures(nonblock, &sig_jobs, &amounts) {
            return Err(ChainError::BadSignature);
        }

        let cb_total: u64 = nonblock.txs[0].outputs.iter().map(|o| o.value).sum();
        let allowed = p.subsidy(height).checked_add(fees).ok_or(ChainError::Overflow)?;
        if cb_total > allowed {
            return Err(ChainError::CoinbaseTooRich);
        }

        // ── the diff this nonblock would make ──
        for op in &spent_inblock {
            created.remove(op);
        }
        // The genesis coinbase is unspendable by rule (as in Bitcoin).
        let created_list = if height > 0 { created.into_iter().collect() } else { Vec::new() };
        Ok(Undo { spent: spent_base, created: created_list })
    }

    /// Check a candidate nonblock (typically a mempool template with a
    /// coinbase) on top of the current tip WITHOUT proof of work and without
    /// changing anything: header rules (bits, time), structure, every
    /// transaction, signature and the coinbase value. A miner runs this before
    /// spending work, so an invalid template is never mined.
    pub fn dry_run(&self, nonblock: &Nonblock, now: u64) -> Result<(), ChainError> {
        if nonblock.header.prev != self.tip_hash() {
            return Err(ChainError::Orphan);
        }
        let height = self.tip.height + 1;
        self.check_header(&nonblock.header, height, now, false)?;
        self.check_structure(nonblock, height)?;
        self.evaluate(nonblock, height)?;
        Ok(())
    }

    /// Remove the tip using already-loaded undo data; `new_tip` is the entry of
    /// its parent.
    fn disconnect_with(&mut self, undo: &Undo, new_tip: EntryData) {
        let height = self.height();
        let hash = self.active.pop().expect("never disconnect genesis");
        self.events.push(ChainEvent::Disconnected { hash, height, undo: undo.clone() });
        for (op, _) in &undo.created {
            self.overlay.insert(*op, None);
        }
        for (op, e) in &undo.spent {
            self.overlay.insert(*op, Some(e.clone()));
        }
        self.utxo_count = self.utxo_count - undo.created.len() as u64 + undo.spent.len() as u64;
        self.tip = new_tip;
    }

    fn disconnect_tip(&mut self) -> Result<(), ChainError> {
        let undo = self.backing.get_undo(&self.tip_hash())?;
        let new_tip = self.entry_req(&self.tip.prev)?;
        self.disconnect_with(&undo, new_tip);
        Ok(())
    }

    // ───────────── public entry point ─────────────

    pub fn accept_nonblock(&mut self, nonblock: &Nonblock, now: u64) -> Result<Outcome, ChainError> {
        let hash = nonblock.header.hash();
        if let Some(e) = self.entry(&hash)? {
            return if e.invalid { Err(ChainError::KnownInvalid) } else { Ok(Outcome::AlreadyKnown) };
        }
        let parent = self.entry(&nonblock.header.prev)?.ok_or(ChainError::Orphan)?;
        if parent.invalid || self.has_invalid_ancestor(&HashMap::new(), &nonblock.header.prev)? {
            return Err(ChainError::InvalidParent);
        }
        let height = parent.height + 1;
        let work = parent.work.saturating_add(Work::of_bits(nonblock.header.bits));
        // Cheap refusal first: a weak branch nobody vouched for is not even checked.
        if self.anti_dos && work < self.anti_dos_work() && !self.approved.contains(&hash) {
            return Err(ChainError::LowWork);
        }
        self.check_checkpoint(&hash, height)?;

        self.check_header(&nonblock.header, height, now, true)?;
        self.check_structure(nonblock, height)?;

        let better = work > self.tip.work;
        let entry = EntryData { prev: nonblock.header.prev, time: nonblock.header.time, bits: nonblock.header.bits, version: nonblock.header.version, height, work, invalid: false };
        self.backing.put_nonblock(&hash, &entry, &Arc::new(nonblock.clone()))?;
        self.events.push(ChainEvent::Inserted(hash));
        self.nonblock_count += 1;
        self.approved.remove(&hash);
        if better { self.activate(hash) } else { Ok(Outcome::SideBranch) }
    }

    /// Make the branch ending at `target` the active chain.
    fn activate(&mut self, target: Hash256) -> Result<Outcome, ChainError> {
        let mut branch = Vec::new();
        let mut cur = target;
        while !self.is_active_checked(&cur)? {
            branch.push(cur);
            cur = self.entry_req(&cur)?.prev;
        }
        branch.reverse();
        let fork_entry = self.entry_req(&cur)?;
        let fork_height = fork_entry.height;

        if fork_height < self.base || (fork_height < self.height() && fork_height + 1 < self.backing.available_from()) {
            // Deeper than the in-memory window, or than what pruning kept.
            return Err(ChainError::TooDeep);
        }
        let old: Vec<Hash256> = self.active[(fork_height + 1 - self.base) as usize..].to_vec();
        let old_tip_work = self.tip.work;
        // Load everything the reorg needs before changing anything, so a
        // missing or corrupt record cannot leave the chain half-switched.
        let mut old_undos = Vec::with_capacity(old.len());
        let mut old_entries = Vec::with_capacity(old.len());
        for h in old.iter().rev() {
            old_undos.push(self.backing.get_undo(h)?);
            self.backing.get_nonblock(h)?;
            old_entries.push(self.entry_req(h)?);
        }
        // The new branch's bodies too: a missing or corrupt record must fail the
        // reorg before anything changes, and must never mark a nonblock invalid.
        for h in &branch {
            self.backing.get_nonblock(h)?;
        }
        // old_* are tip-first; after removing old_entries[i] the tip becomes its parent.
        for (i, undo) in old_undos.iter().enumerate() {
            let new_tip = if i + 1 < old_entries.len() { old_entries[i + 1] } else { fork_entry };
            self.disconnect_with(undo, new_tip);
        }
        for (i, h) in branch.iter().enumerate() {
            if let Err(e) = self.connect_active(*h) {
                // Only consensus failures condemn a nonblock; an I/O error or
                // inconsistent stored data says nothing about its validity.
                if !matches!(e, ChainError::Backing(_) | ChainError::Inconsistent) {
                    for bad in &branch[i..] {
                        self.backing.mark_invalid(bad)?;
                        self.events.push(ChainEvent::Invalidated(*bad));
                    }
                    // Other branches above the bad nonblock are now invalid too; they are
                    // found by walking up from them (`has_invalid_ancestor`).
                    let h = self.entry_req(&branch[i])?.height;
                    self.lowest_invalid = self.lowest_invalid.min(h);
                    *self.clean_ancestry.lock().expect("ancestry cache") = Lru::new(CLEAN_ANCESTRY_CAP);
                    // The part of the branch connected so far is valid: if it alone has more
                    // work than the chain we left, it is the best valid chain, so stay on it.
                    if i > 0 && self.tip.work > old_tip_work {
                        return Err(e);
                    }
                }
                for _ in 0..i {
                    self.disconnect_tip()?;
                }
                for h in &old {
                    self.connect_active(*h)?;
                }
                return Err(e);
            }
        }
        Ok(if old.is_empty() { Outcome::Extended } else { Outcome::Reorg { disconnected: old.len(), connected: branch.len() } })
    }
}

/// A change of the active chain, in the order it happened. The mempool uses
/// these to drop confirmed transactions and to take back those of
/// disconnected nonblocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppliedChange {
    Connected(Hash256),
    Disconnected(Hash256),
    /// The feed overflowed and individual changes were lost: re-check everything.
    Resync,
}

impl AppliedChange {
    pub fn from_events(events: &[ChainEvent]) -> Vec<AppliedChange> {
        events
            .iter()
            .filter_map(|e| match e {
                ChainEvent::Connected { hash, .. } => Some(AppliedChange::Connected(*hash)),
                ChainEvent::Disconnected { hash, .. } => Some(AppliedChange::Disconnected(*hash)),
                _ => None,
            })
            .collect()
    }
}
