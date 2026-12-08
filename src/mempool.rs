//! Mempool: transactions waiting for a nonblock, with relay policy.
//!
//! Policy lives here, not in consensus, so it can change without a fork:
//! minimum fee rate, dust limit, relay size limits, ancestor/descendant limits,
//! a memory budget with eviction by fee rate, expiry. Fees are never set by hand:
//! `estimate_fee_rate` derives the going rate from how much the mempool holds
//! compared with what the next nonblocks can carry, and stays at the (very low)
//! floor whenever there is room.
//!
//! Replace-by-fee is on (any transaction can be replaced, `MempoolConfig::rbf`):
//! a transaction that spends an output another mempool transaction already
//! spends replaces it, and everything depending on it, if it pays a higher fee
//! rate than each transaction it directly conflicts with AND at least the total
//! fee of everything it displaces plus the price of its own bytes, replaces at
//! most 100 transactions, and does not spend an output of what it replaces.
//!
//! Packages: eviction judges an entry by its DESCENDANT score (itself plus
//! everything that depends on it), so a cheap parent with a rich child outlives
//! an unrelated mid-priced transaction; `accept_package` takes a parent that is
//! below the fee floor together with a child that pays for both.
//!
//! Nonblock templates pick by ancestor-package fee rate, so a rich child can pull
//! a cheap parent into a nonblock (child-pays-for-parent). Fee-rate ordering is
//! kept in an index, so eviction, the fee estimate and templates touch only the
//! entries they need, not the whole pool.

use crate::chain::{AppliedChange, Chain};
use crate::codec::{Reader, write_varint};
use crate::hash::{Hash256, sha256d};
use crate::nonblock::Nonblock;
use crate::params::{MAX_MONEY, Params};
use crate::tx::{OutPoint, SpendError, Transaction, TxError, is_final};
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

/// Bytes of a nonblock kept free for its header and coinbase.
const TEMPLATE_RESERVE: usize = 2_000;
const FILE_MAGIC: &[u8; 4] = b"NTHM";
const FILE_VERSION: u32 = 3; // 3: ML-DSA-87 + SLH-DSA transaction format
/// Rough size of an input (outpoint, key, signature) and an output, for the dust rule.
const INPUT_BYTES: u64 = (32 + 4 + 3 + crate::keys::PUBKEY_BYTES + 3 + crate::keys::SIG_BYTES) as u64;
const OUTPUT_BYTES: u64 = 8 + 32;

/// Default relay floor: 10 units per kB. A typical 4 kB transaction pays 40 units
/// (4e-7 coin); the market rate (`estimate_fee_rate`) rises on its own when blocks fill.
pub const DEFAULT_MIN_FEE_PER_KB: u64 = 10;

/// Fee for `size` bytes at `per_kb` units per 1000 bytes, rounded up.
pub fn fee_for(size: usize, per_kb: u64) -> u64 {
    (u128::from(size as u64) * u128::from(per_kb)).div_ceil(1000).min(u128::from(u64::MAX)) as u64
}

#[derive(Clone, Debug)]
pub struct MempoolConfig {
    /// Memory budget for transaction bytes; the lowest fee rates are evicted first.
    pub max_bytes: usize,
    /// Fee floor in units per 1000 bytes (1 unit = 10^-8 coin).
    pub min_fee_per_kb: u64,
    /// Outputs below this are refused (they would cost more to spend than they hold).
    pub dust_limit: u64,
    /// Relay limit for memos (consensus allows up to 64 KiB).
    pub max_memo_bytes: usize,
    /// Relay limit for one transaction.
    pub max_tx_bytes: usize,
    pub max_ancestors: usize,
    pub max_descendants: usize,
    /// Drop transactions that waited this long.
    pub expiry_secs: u64,
    /// Bytes one nonblock can carry (for the fee estimate and templates).
    pub nonblock_bytes: usize,
    /// Allow replace-by-fee.
    pub rbf: bool,
    /// A replacement may displace at most this many transactions (with descendants).
    pub max_replacements: usize,
}

impl MempoolConfig {
    pub fn for_params(p: &Params) -> Self {
        let min_fee_per_kb = DEFAULT_MIN_FEE_PER_KB;
        Self {
            max_bytes: 64 * 1024 * 1024,
            min_fee_per_kb,
            // Spending an output costs about one input; keep outputs worth at least 3x that.
            dust_limit: fee_for(3 * (INPUT_BYTES + OUTPUT_BYTES) as usize, min_fee_per_kb),
            max_memo_bytes: 32 * 1024,
            max_tx_bytes: crate::tx::MAX_TX_BYTES,
            max_ancestors: 25,
            max_descendants: 25,
            expiry_secs: 14 * 24 * 3600,
            nonblock_bytes: p.max_nonblock_bytes,
            rbf: true,
            max_replacements: 100,
        }
    }
}

fn spend_error(e: SpendError) -> MempoolError {
    match e {
        SpendError::WrongLock => MempoolError::WrongLock,
        SpendError::BadPreimage => MempoolError::BadPreimage,
        SpendError::TimeLocked => MempoolError::TimeLocked,
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MempoolError {
    #[error(transparent)]
    Tx(#[from] TxError),
    #[error("coinbase transactions are not relayed")]
    Coinbase,
    #[error("already in the mempool")]
    AlreadyKnown,
    #[error("transaction too large for relay")]
    TooLarge,
    #[error("memo too large for relay")]
    MemoTooLarge,
    #[error("an output is below the dust limit")]
    Dust,
    #[error("transaction is not final yet")]
    NotFinal,
    #[error("input missing or already spent")]
    MissingInput,
    #[error("coinbase output not mature")]
    Immature,
    #[error("public key does not match output lock")]
    WrongLock,
    #[error("secret does not match the hash lock")]
    BadPreimage,
    #[error("time lock of the spent coin not reached yet")]
    TimeLocked,
    #[error("invalid signature")]
    BadSignature,
    #[error("outputs exceed inputs")]
    Overspend,
    #[error("conflicts with a mempool transaction that spends the same output (replacement disabled)")]
    Conflict(Hash256),
    #[error("replacement must pay a higher fee rate than every transaction it conflicts with")]
    RbfFeeRateTooLow,
    #[error("replacement must pay at least the fees of everything it replaces plus its own relay cost: needs {required}, pays {paid}")]
    RbfFeeTooLow { required: u64, paid: u64 },
    #[error("replacement would displace too many transactions")]
    RbfTooManyReplacements,
    #[error("replacement spends an output of a transaction it replaces")]
    RbfSpendsReplaced,
    #[error("fee too low: pays {paid}, needs at least {required}")]
    FeeTooLow { required: u64, paid: u64 },
    #[error("too many unconfirmed ancestors")]
    TooManyAncestors,
    #[error("an ancestor would have too many unconfirmed descendants")]
    TooManyDescendants,
    #[error("mempool is full and this fee rate is too low to enter")]
    MempoolFull,
    #[error("package is empty or too large")]
    PackageTooLarge,
    #[error("package transactions must come parents first")]
    PackageNotSorted,
    #[error("package pays too little for its size: needs {required}, pays {paid}")]
    PackageFeeTooLow { required: u64, paid: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub txid: Hash256,
    pub fee: u64,
    pub size: usize,
    /// Transactions this one replaced (empty unless replace-by-fee fired).
    pub replaced: Vec<Hash256>,
}

struct Entry {
    tx: Arc<Transaction>,
    size: usize,
    fee: u64,
    added_at: u64,
    /// Insertion order, used to break ties (a re-added parent can have a larger
    /// number than its child; dependencies come from `parents`, not from this).
    seq: u64,
    parents: HashSet<Hash256>,
    children: HashSet<Hash256>,
    /// This entry plus everything that depends on it (its descendant package).
    desc_fee: u64,
    desc_size: usize,
}

/// Transactions chosen for a nonblock, parents before children.
#[derive(Debug, Clone, Default)]
pub struct Template {
    pub txs: Vec<Arc<Transaction>>,
    /// Sum of their fees: the coinbase may claim subsidy plus this.
    pub fees: u64,
    pub bytes: usize,
}

/// Position of an entry in the fee-rate index: lowest rate first, older first
/// among equals. `rate` is fee/size as a 64.64 fixed-point number (monotone).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RateKey {
    rate: u128,
    seq: u64,
    txid: Hash256,
}

fn rate_of(fee: u64, size: usize) -> u128 {
    (u128::from(fee) << 64) / (size.max(1) as u128)
}

/// How soon a payment should be confirmed; sets its fee rate (see `Mempool::fee_rate_for`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeSpeed {
    /// Within about six nonblocks.
    Slow,
    /// Within about two.
    Normal,
    /// In the next one.
    Fast,
    /// This many units per 1000 bytes (never below the relay floor).
    Manual(u64),
}

impl FeeSpeed {
    /// `slow`, `normal`, `fast`, or a number of units per 1000 bytes.
    pub fn parse(s: &str) -> Option<FeeSpeed> {
        match s.trim() {
            "slow" => Some(FeeSpeed::Slow),
            "normal" | "" => Some(FeeSpeed::Normal),
            "fast" => Some(FeeSpeed::Fast),
            n => n.parse().ok().filter(|r| *r > 0).map(FeeSpeed::Manual),
        }
    }

    pub fn name(&self) -> String {
        match self {
            FeeSpeed::Slow => "slow".into(),
            FeeSpeed::Normal => "normal".into(),
            FeeSpeed::Fast => "fast".into(),
            FeeSpeed::Manual(r) => r.to_string(),
        }
    }
}

pub struct Mempool {
    cfg: MempoolConfig,
    entries: HashMap<Hash256, Entry>,
    /// Every entry ordered by fee rate (lowest first).
    by_rate: BTreeSet<RateKey>,
    /// Every entry ordered by DESCENDANT-package rate (lowest first): the eviction order.
    by_desc: BTreeSet<RateKey>,
    /// Which mempool transaction spends each outpoint.
    spent: HashMap<OutPoint, Hash256>,
    bytes: usize,
    next_seq: u64,
}

/// `a` pays a strictly higher fee rate than `b` (cross-multiplied, no rounding).
fn higher_rate(a: (u64, usize), b: (u64, usize)) -> bool {
    u128::from(a.0) * b.1 as u128 > u128::from(b.0) * a.1 as u128
}

impl Mempool {
    pub fn new(cfg: MempoolConfig) -> Self {
        Self { cfg, entries: HashMap::new(), by_rate: BTreeSet::new(), by_desc: BTreeSet::new(), spent: HashMap::new(), bytes: 0, next_seq: 0 }
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.cfg
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }
    pub fn get(&self, txid: &Hash256) -> Option<Arc<Transaction>> {
        self.entries.get(txid).map(|e| e.tx.clone())
    }
    /// Ids of everything in the pool (for announcing it to a new peer).
    pub fn txids(&self) -> Vec<Hash256> {
        self.entries.keys().copied().collect()
    }
    /// The mempool transaction that spends `op`, if any.
    pub fn spender_of(&self, op: &OutPoint) -> Option<Hash256> {
        self.spent.get(op).copied()
    }
    pub fn fee_of(&self, txid: &Hash256) -> Option<u64> {
        self.entries.get(txid).map(|e| e.fee)
    }

    /// Validate a transaction against the active chain and the mempool and add it.
    pub fn accept(&mut self, chain: &Chain, tx: Transaction, now: u64) -> Result<Accepted, MempoolError> {
        self.accept_with(chain, tx, now, true, true)
    }

    /// `enforce_floor: false` lets a member of a package pay less than the floor on
    /// its own (the package as a whole is checked by the caller); `allow_replace:
    /// false` turns any conflict into an error instead of a replacement.
    fn accept_with(&mut self, chain: &Chain, tx: Transaction, now: u64, enforce_floor: bool, allow_replace: bool) -> Result<Accepted, MempoolError> {
        let cfg = &self.cfg;
        tx.check()?;
        if tx.is_coinbase() {
            return Err(MempoolError::Coinbase);
        }
        let size = tx.encode().len();
        if size > cfg.max_tx_bytes {
            return Err(MempoolError::TooLarge);
        }
        if tx.memo.len() > cfg.max_memo_bytes {
            return Err(MempoolError::MemoTooLarge);
        }
        if tx.outputs.iter().any(|o| o.value < cfg.dust_limit) {
            return Err(MempoolError::Dust);
        }
        let next_height = chain.height() + 1;
        let mtp = chain.median_time_past(&chain.tip_hash()).unwrap_or(0);
        if !is_final(tx.lock_time, next_height, mtp) {
            return Err(MempoolError::NotFinal);
        }
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::AlreadyKnown);
        }

        let mut parents = HashSet::new();
        let mut conflicts: HashSet<Hash256> = HashSet::new();
        let mut input_sum: u64 = 0;
        let mut amounts = Vec::with_capacity(tx.inputs.len());
        for input in tx.inputs.iter() {
            if let Some(owner) = self.spent.get(&input.prevout) {
                conflicts.insert(*owner);
            }
            // An unconfirmed parent's outputs count as created in the next nonblock.
            let (value, lock, created) = match self.entries.get(&input.prevout.txid) {
                Some(parent) => {
                    let out = parent.tx.outputs.get(input.prevout.vout as usize).ok_or(MempoolError::MissingInput)?;
                    parents.insert(input.prevout.txid);
                    (out.value, out.lock, next_height)
                }
                None => {
                    let e = chain.utxo(&input.prevout).ok_or(MempoolError::MissingInput)?;
                    if e.coinbase && next_height.saturating_sub(e.height) < chain.params.coinbase_maturity {
                        return Err(MempoolError::Immature);
                    }
                    (e.out.value, e.out.lock, e.height)
                }
            };
            input.check_spend(&lock, created, next_height, mtp).map_err(spend_error)?;
            amounts.push(value);
            input_sum = input_sum.checked_add(value).filter(|s| *s <= MAX_MONEY).ok_or(MempoolError::Overspend)?;
        }
        let output_sum: u64 = tx.outputs.iter().map(|o| o.value).sum(); // bounded by check()
        let fee = input_sum.checked_sub(output_sum).ok_or(MempoolError::Overspend)?;
        let required = fee_for(size, self.cfg.min_fee_per_kb);
        if enforce_floor && fee < required {
            return Err(MempoolError::FeeTooLow { required, paid: fee });
        }

        // Replace-by-fee rules (cheap checks before the expensive signatures).
        let mut replaced: HashSet<Hash256> = HashSet::new();
        if !conflicts.is_empty() {
            if !self.cfg.rbf || !allow_replace {
                return Err(MempoolError::Conflict(*conflicts.iter().min().expect("non-empty")));
            }
            for c in &conflicts {
                let e = &self.entries[c];
                if !higher_rate((fee, size), (e.fee, e.size)) {
                    return Err(MempoolError::RbfFeeRateTooLow);
                }
            }
            replaced = self.collect(&conflicts, |e| &e.children);
            if replaced.len() > self.cfg.max_replacements {
                return Err(MempoolError::RbfTooManyReplacements);
            }
            if parents.iter().any(|p| replaced.contains(p)) {
                return Err(MempoolError::RbfSpendsReplaced);
            }
            let replaced_fee: u64 = replaced.iter().map(|h| self.entries[h].fee).sum();
            let required_total = replaced_fee.saturating_add(required);
            if fee < required_total {
                return Err(MempoolError::RbfFeeTooLow { required: required_total, paid: fee });
            }
        }

        // Unconfirmed-chain limits.
        let ancestors = self.collect(&parents, |e| &e.parents);
        if ancestors.len() > self.cfg.max_ancestors {
            return Err(MempoolError::TooManyAncestors);
        }
        for a in &ancestors {
            let descendants = self.collect(&HashSet::from([*a]), |e| &e.children);
            if descendants.len() > self.cfg.max_descendants {
                return Err(MempoolError::TooManyDescendants);
            }
        }

        // Plan the room it needs before touching anything: what the replacement
        // displaces is already doomed, an ancestor of this transaction is never
        // evicted (it would be left spending a vanished output), and the newcomer
        // must be richer per byte than everything else it pushes out.
        let replaced_bytes: usize = replaced.iter().map(|h| self.entries[h].size).sum();
        let victims =
            if self.bytes - replaced_bytes + size > self.cfg.max_bytes { Some(self.plan_eviction(size, fee, &ancestors, &replaced, replaced_bytes).ok_or(MempoolError::MempoolFull)?) } else { None };

        // Signatures last: they are the expensive part, so a transaction that is
        // refused anyway (too little fee, too long a chain, no room) never gets here.
        let parts = tx.sighash_parts(&amounts);
        for idx in 0..tx.inputs.len() {
            if !tx.verify_input_with(&parts, idx, chain.params.chain_id) {
                return Err(MempoolError::BadSignature);
            }
        }

        // Nothing can fail from here on. Link the newcomer under its parents first:
        // removing what it replaces or evicts must not drop a below-floor parent
        // as childless while the child that pays for it is about to be added.
        for p in &parents {
            if let Some(pe) = self.entries.get_mut(p) {
                pe.children.insert(txid);
            }
        }
        let mut replaced_ids: Vec<Hash256> = replaced.iter().copied().collect();
        replaced_ids.sort();
        self.remove_set(&replaced_ids);
        if let Some(victims) = victims {
            for v in victims {
                self.remove_with_descendants(&v);
            }
        }
        debug_assert!(parents.iter().all(|p| self.entries.contains_key(p)), "a parent of the newcomer was removed");
        for input in &tx.inputs {
            self.spent.insert(input.prevout, txid);
        }
        // A child may already be waiting for this transaction (its parent was
        // confirmed when the child entered, and came back after a reorganisation).
        let mut children = HashSet::new();
        for vout in 0..tx.outputs.len() {
            if let Some(spender) = self.spent.get(&OutPoint { txid, vout: vout as u32 }) {
                children.insert(*spender);
            }
        }
        for c in &children {
            if let Some(ce) = self.entries.get_mut(c) {
                ce.parents.insert(txid);
            }
        }
        self.bytes += size;
        let seq = self.next_seq;
        self.next_seq += 1;
        // Its descendant package: itself plus whatever already waits on it.
        let waiting = self.collect(&children, |e| &e.children);
        let desc_fee = fee + waiting.iter().map(|h| self.entries[h].fee).sum::<u64>();
        let desc_size = size + waiting.iter().map(|h| self.entries[h].size).sum::<usize>();
        self.by_rate.insert(RateKey { rate: rate_of(fee, size), seq, txid });
        self.by_desc.insert(RateKey { rate: rate_of(desc_fee, desc_size), seq, txid });
        self.entries.insert(txid, Entry { tx: Arc::new(tx), size, fee, added_at: now, seq, parents, children, desc_fee, desc_size });
        // Everything above it now has one more descendant package to count.
        self.refresh_desc(&ancestors);
        Ok(Accepted { txid, fee, size, replaced: replaced_ids })
    }

    /// Which entries to evict to fit `size` more bytes: cheapest first (with
    /// their descendants), skipping `protected` and what is `doomed` already
    /// (`freed` bytes), each strictly cheaper per byte than the newcomer. Walks
    /// the rate index from the cheap end, so it touches only what it evicts.
    fn plan_eviction(&self, size: usize, fee: u64, protected: &HashSet<Hash256>, doomed0: &HashSet<Hash256>, freed0: usize) -> Option<Vec<Hash256>> {
        let mut doomed: HashSet<Hash256> = doomed0.clone();
        let mut freed = freed0;
        let mut victims = Vec::new();
        // Judged by descendant score: a cheap parent whose child pays well is worth
        // keeping, and evicting an entry always takes its descendants with it.
        for key in self.by_desc.iter() {
            if self.bytes - freed + size <= self.cfg.max_bytes {
                break;
            }
            let h = &key.txid;
            if protected.contains(h) || doomed.contains(h) {
                continue;
            }
            let e = &self.entries[h];
            if !higher_rate((fee, size), (e.desc_fee, e.desc_size)) {
                return None;
            }
            for d in self.collect(&HashSet::from([*h]), |x| &x.children) {
                if doomed.insert(d) {
                    freed += self.entries[&d].size;
                }
            }
            victims.push(*h);
        }
        (self.bytes - freed + size <= self.cfg.max_bytes).then_some(victims)
    }

    /// Transitive closure over `parents` or `children` links, starting after `from`.
    fn collect(&self, from: &HashSet<Hash256>, links: impl Fn(&Entry) -> &HashSet<Hash256>) -> HashSet<Hash256> {
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut stack: Vec<Hash256> = from.iter().copied().collect();
        while let Some(h) = stack.pop() {
            if let Some(e) = self.entries.get(&h) {
                for n in links(e) {
                    // A link to an id that is not (or not yet) an entry is never
                    // followed or returned: callers index `entries` with the result.
                    if self.entries.contains_key(n) && seen.insert(*n) {
                        stack.push(*n);
                    }
                }
            }
        }
        // `from` itself belongs to the closure for ancestor counting.
        seen.extend(from.iter().filter(|h| self.entries.contains_key(*h)));
        seen
    }

    fn remove_one(&mut self, txid: &Hash256) {
        let Some(e) = self.entries.remove(txid) else { return };
        // Everything above loses a descendant: remember who, refresh after unlinking.
        let above: HashSet<Hash256> = {
            let mut seen = HashSet::new();
            let mut stack: Vec<Hash256> = e.parents.iter().copied().collect();
            while let Some(h) = stack.pop() {
                if seen.insert(h)
                    && let Some(pe) = self.entries.get(&h)
                {
                    stack.extend(pe.parents.iter().copied());
                }
            }
            seen
        };
        self.by_rate.remove(&RateKey { rate: rate_of(e.fee, e.size), seq: e.seq, txid: *txid });
        self.by_desc.remove(&RateKey { rate: rate_of(e.desc_fee, e.desc_size), seq: e.seq, txid: *txid });
        self.bytes -= e.size;
        for input in &e.tx.inputs {
            if self.spent.get(&input.prevout) == Some(txid) {
                self.spent.remove(&input.prevout);
            }
        }
        for p in &e.parents {
            if let Some(pe) = self.entries.get_mut(p) {
                pe.children.remove(txid);
            }
        }
        for c in &e.children {
            if let Some(ce) = self.entries.get_mut(c) {
                ce.parents.remove(txid);
            }
        }
        self.refresh_desc(&above);
        // Entries below lost an ancestor but keep their own descendant stats.
    }

    /// Recompute the descendant package of each entry in `set` (those that exist).
    fn refresh_desc(&mut self, set: &HashSet<Hash256>) {
        for h in set {
            let Some(e) = self.entries.get(h) else { continue };
            let below = self.collect(&e.children, |x| &x.children);
            let fee = e.fee + below.iter().map(|d| self.entries[d].fee).sum::<u64>();
            let size = e.size + below.iter().map(|d| self.entries[d].size).sum::<usize>();
            if fee == e.desc_fee && size == e.desc_size {
                continue;
            }
            let (seq, old) = (e.seq, RateKey { rate: rate_of(e.desc_fee, e.desc_size), seq: e.seq, txid: *h });
            self.by_desc.remove(&old);
            self.by_desc.insert(RateKey { rate: rate_of(fee, size), seq, txid: *h });
            let e = self.entries.get_mut(h).expect("exists");
            e.desc_fee = fee;
            e.desc_size = size;
        }
    }

    /// Remove exactly these entries (a closed set: nothing outside depends on them
    /// being kept), then drop any below-floor parent that no longer has a child to
    /// justify it.
    fn remove_set(&mut self, doomed: &[Hash256]) {
        let gone: HashSet<Hash256> = doomed.iter().copied().collect();
        let mut survivors: Vec<Hash256> = Vec::new();
        for h in doomed {
            if let Some(e) = self.entries.get(h) {
                survivors.extend(e.parents.iter().filter(|p| !gone.contains(*p)).copied());
            }
        }
        for h in doomed {
            self.remove_one(h);
        }
        self.drop_orphaned_subfloor(survivors);
    }

    /// A transaction below the fee floor is only here because a child paid for it
    /// (`accept_package`). Once nothing depends on it any more it must go too.
    fn drop_orphaned_subfloor(&mut self, mut candidates: Vec<Hash256>) {
        while let Some(h) = candidates.pop() {
            let Some(e) = self.entries.get(&h) else { continue };
            let below_floor = e.fee < fee_for(e.size, self.cfg.min_fee_per_kb);
            if below_floor && e.children.is_empty() {
                candidates.extend(e.parents.iter().copied());
                self.remove_one(&h);
            }
        }
    }

    fn remove_with_descendants(&mut self, txid: &Hash256) {
        let mut doomed: Vec<Hash256> = self.collect(&HashSet::from([*txid]), |e| &e.children).into_iter().collect();
        doomed.push(*txid);
        doomed.sort();
        doomed.dedup();
        self.remove_set(&doomed);
    }

    /// Accept a parent and its child(ren) together: the package as a whole must pay
    /// the floor, so a rich child can pull in a parent that is below it on its own
    /// (child-pays-for-parent at admission). Parents must come first; nothing is
    /// replaced; on any failure nothing from the package stays.
    pub fn accept_package(&mut self, chain: &Chain, txs: Vec<Transaction>, now: u64) -> Result<Vec<Accepted>, MempoolError> {
        const MAX_PACKAGE_TXS: usize = 25;
        if txs.is_empty() || txs.len() > MAX_PACKAGE_TXS || txs.iter().map(|t| t.encode().len()).sum::<usize>() > 4 * self.cfg.max_tx_bytes {
            return Err(MempoolError::PackageTooLarge);
        }
        let ids: Vec<Hash256> = txs.iter().map(Transaction::txid).collect();
        for (i, tx) in txs.iter().enumerate() {
            if tx.inputs.iter().any(|inp| ids.iter().position(|x| *x == inp.prevout.txid).is_some_and(|j| j >= i)) {
                return Err(MempoolError::PackageNotSorted);
            }
        }
        let mut added: Vec<Accepted> = Vec::new();
        let mut failure = None;
        for tx in txs {
            match self.accept_with(chain, tx, now, false, false) {
                Ok(a) => added.push(a),
                Err(MempoolError::AlreadyKnown) => {}
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if failure.is_none() {
            let fee: u64 = added.iter().map(|a| a.fee).sum();
            let size: usize = added.iter().map(|a| a.size).sum();
            let required = fee_for(size, self.cfg.min_fee_per_kb);
            if fee < required {
                failure = Some(MempoolError::PackageFeeTooLow { required, paid: fee });
            }
            // A member below the floor is only worth keeping for a child that pays for
            // it. One with no child in the pool would stay as free, unpaid relay.
            if failure.is_none() {
                for a in &added {
                    let e = &self.entries[&a.txid];
                    let own = fee_for(e.size, self.cfg.min_fee_per_kb);
                    if e.fee < own && e.children.is_empty() {
                        failure = Some(MempoolError::PackageFeeTooLow { required: own, paid: e.fee });
                        break;
                    }
                }
            }
        }
        if let Some(e) = failure {
            let mut doomed: Vec<Hash256> = added.iter().map(|a| a.txid).collect();
            doomed.sort();
            // Take out everything we added and whatever came to depend on it.
            for h in doomed.clone() {
                if self.entries.contains_key(&h) {
                    self.remove_with_descendants(&h);
                }
            }
            return Err(e);
        }
        Ok(added)
    }

    /// Accept transactions given parents first (a saved mempool, or the payments of a
    /// nonblock rolled back), keeping child-pays-for-parent pairs: a parent below the
    /// floor is held back and offered again as a package with the first child that
    /// pays for it. Returns how many were kept.
    fn accept_in_order(&mut self, chain: &Chain, txs: Vec<(Transaction, u64)>) -> usize {
        let mut held: HashMap<Hash256, (Transaction, u64)> = HashMap::new();
        let mut order: Vec<Hash256> = Vec::new();
        let mut kept = 0;
        for (tx, at) in txs {
            match self.accept(chain, tx.clone(), at) {
                Ok(_) => kept += 1,
                Err(MempoolError::FeeTooLow { .. }) if held.len() < 25 => {
                    let id = tx.txid();
                    order.push(id);
                    held.insert(id, (tx, at));
                }
                Err(MempoolError::MissingInput) if tx.inputs.iter().any(|i| held.contains_key(&i.prevout.txid)) => {
                    // The held ancestors it needs, oldest first, then the child.
                    let mut need: HashSet<Hash256> = HashSet::new();
                    let mut stack: Vec<Hash256> = tx.inputs.iter().map(|i| i.prevout.txid).filter(|t| held.contains_key(t)).collect();
                    while let Some(h) = stack.pop() {
                        if need.insert(h) {
                            stack.extend(held[&h].0.inputs.iter().map(|i| i.prevout.txid).filter(|t| held.contains_key(t)));
                        }
                    }
                    let mut pkg: Vec<Transaction> = order.iter().filter(|h| need.contains(*h)).map(|h| held[h].0.clone()).collect();
                    pkg.push(tx);
                    if let Ok(added) = self.accept_package(chain, pkg, at) {
                        kept += added.len();
                        for h in &need {
                            held.remove(h);
                        }
                        order.retain(|h| held.contains_key(h));
                    }
                }
                Err(_) => {}
            }
        }
        kept
    }

    // ───────────── chain interaction ─────────────

    /// A nonblock was connected: drop what it confirmed and everything that
    /// conflicts with it (spends an output it spent).
    pub fn remove_for_nonblock(&mut self, nb: &Nonblock) {
        let mut orphaned_parents: Vec<Hash256> = Vec::new();
        for tx in nb.txs.iter().skip(1) {
            let txid = tx.txid();
            if let Some(e) = self.entries.get(&txid) {
                orphaned_parents.extend(e.parents.iter().copied());
                self.remove_one(&txid);
            }
            for input in &tx.inputs {
                if let Some(owner) = self.spent.get(&input.prevout).copied()
                    && owner != txid
                {
                    self.remove_with_descendants(&owner);
                }
            }
        }
        // A below-floor parent whose paying child was confirmed without it (it cannot
        // be, a child needs its parent first, but the bookkeeping does not rely on it).
        self.drop_orphaned_subfloor(orphaned_parents);
    }

    /// Bring the mempool in line with chain changes. Looks at where the chain
    /// ended up, not at the order of events (a nonblock connected and then
    /// disconnected inside one feed leaves no trace): transactions of
    /// nonblocks that are no longer active come back (oldest first, so parents
    /// precede children), those of active ones are removed with their
    /// conflicts, and whatever is invalid on the new chain is dropped. A
    /// `Resync` (lost events) just re-checks every entry.
    pub fn apply_changes(&mut self, chain: &Chain, changes: &[AppliedChange], now: u64) {
        let mut resync = false;
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut gone: Vec<Hash256> = Vec::new(); // in disconnect order
        let mut came: Vec<Hash256> = Vec::new();
        for c in changes {
            match c {
                AppliedChange::Resync => resync = true,
                AppliedChange::Disconnected(h) => {
                    if seen.insert(*h) || !gone.contains(h) {
                        gone.push(*h);
                    }
                }
                AppliedChange::Connected(h) => came.push(*h),
            }
        }
        let mut restored_any = false;
        for h in gone.iter().rev() {
            if chain.is_active(h) {
                continue; // it was disconnected and connected again
            }
            if let Some(nb) = chain.nonblock(h) {
                restored_any = true;
                self.accept_in_order(chain, nb.txs.iter().skip(1).map(|tx| (tx.clone(), now)).collect());
            }
        }
        let mut done: HashSet<Hash256> = HashSet::new();
        for h in came {
            if !done.insert(h) || !chain.is_active(&h) {
                continue; // later rolled back: its transactions stay
            }
            if let Some(nb) = chain.nonblock(&h) {
                self.remove_for_nonblock(&nb);
            }
        }
        if resync || restored_any || !gone.is_empty() {
            self.drop_invalid(chain);
        }
    }

    /// Drop entries that no longer fit the chain (see `drop_invalid`) and any whose
    /// bookkeeping is broken. The miner calls it when a template fails its dry run.
    pub fn revalidate(&mut self, chain: &Chain) {
        self.drop_invalid(chain);
        // Entries left spending an output that is neither in the pool nor on the chain.
        let broken: Vec<Hash256> = self
            .entries
            .iter()
            .filter(|(_, e)| e.tx.inputs.iter().any(|i| !self.entries.contains_key(&i.prevout.txid) && chain.utxo(&i.prevout).is_none()) || e.parents.iter().any(|p| !self.entries.contains_key(p)))
            .map(|(h, _)| *h)
            .collect();
        for h in broken {
            if self.entries.contains_key(&h) {
                self.remove_with_descendants(&h);
            }
        }
    }

    /// Remove transactions that are no longer valid for the next nonblock (after a
    /// reorganisation): inputs gone or immature again, or a `lock_time` above the next
    /// height because the new chain is shorter. One left in would make every template
    /// fail its dry run, so the miner could not mine at all.
    fn drop_invalid(&mut self, chain: &Chain) {
        let next_height = chain.height() + 1;
        let mtp = chain.median_time_past(&chain.tip_hash()).unwrap_or(0);
        // An entry the chain already confirmed (after lost events) goes on its own:
        // its children spend outputs that now exist on the chain and stay valid.
        let confirmed: Vec<Hash256> = self.entries.iter().filter(|(h, e)| (0..e.tx.outputs.len()).any(|v| chain.utxo(&OutPoint { txid: **h, vout: v as u32 }).is_some())).map(|(h, _)| *h).collect();
        for h in confirmed {
            self.remove_one(&h);
        }
        loop {
            let bad: Vec<Hash256> = self
                .entries
                .iter()
                .filter(|(_, e)| {
                    !is_final(e.tx.lock_time, next_height, mtp)
                        || e.tx.inputs.iter().any(|i| {
                            if let Some(parent) = self.entries.get(&i.prevout.txid) {
                                // A policy's relative lock cannot be met by an unconfirmed coin.
                                return parent.tx.outputs.get(i.prevout.vout as usize).is_none_or(|o| i.check_spend(&o.lock, next_height, next_height, mtp).is_err());
                            }
                            match chain.utxo(&i.prevout) {
                                None => true,
                                Some(u) => (u.coinbase && next_height.saturating_sub(u.height) < chain.params.coinbase_maturity) || i.check_spend(&u.out.lock, u.height, next_height, mtp).is_err(),
                            }
                        })
                })
                .map(|(h, _)| *h)
                .collect();
            if bad.is_empty() {
                break;
            }
            for h in bad {
                self.remove_with_descendants(&h);
            }
        }
    }

    /// Drop transactions that have waited longer than the expiry (with descendants).
    pub fn expire(&mut self, now: u64) -> usize {
        let old: Vec<Hash256> = self.entries.iter().filter(|(_, e)| now.saturating_sub(e.added_at) > self.cfg.expiry_secs).map(|(h, _)| *h).collect();
        let before = self.entries.len();
        for h in old {
            self.remove_with_descendants(&h);
        }
        before - self.entries.len()
    }

    // ───────────── fees and templates ─────────────

    /// The fee rate (units per kB) a new transaction needs to be confirmed
    /// within about `target_blocks` nonblocks: the floor while everything
    /// waiting fits in that many nonblocks, otherwise one unit more than the
    /// marginal transaction at that capacity.
    pub fn estimate_fee_rate(&self, target_blocks: usize) -> u64 {
        let floor = self.cfg.min_fee_per_kb;
        let capacity = target_blocks.max(1).saturating_mul(self.cfg.nonblock_bytes.saturating_sub(TEMPLATE_RESERVE));
        if self.bytes <= capacity {
            return floor;
        }
        let mut used = 0usize;
        for key in self.by_rate.iter().rev() {
            let e = &self.entries[&key.txid];
            used += e.size;
            if used > capacity {
                return ((u128::from(e.fee) * 1000).div_ceil(e.size as u128) as u64 + 1).max(floor);
            }
        }
        floor
    }

    /// The fee rate (units per 1000 bytes) for a payment that should get in at `speed`.
    pub fn fee_rate_for(&self, speed: FeeSpeed) -> u64 {
        let floor = self.cfg.min_fee_per_kb;
        match speed {
            FeeSpeed::Slow => self.estimate_fee_rate(6),
            FeeSpeed::Normal => self.estimate_fee_rate(2),
            // A quarter above what the next nonblock takes, and at least twice the floor, so it
            // stays ahead of payments that arrive after it.
            FeeSpeed::Fast => self.estimate_fee_rate(1).saturating_mul(5).div_ceil(4).max(floor.saturating_mul(2)),
            FeeSpeed::Manual(rate) => rate.max(floor),
        }
    }

    /// Choose transactions for a nonblock by ancestor-package fee rate: a
    /// transaction is judged together with its not-yet-chosen ancestors, so a rich
    /// child can pull a cheap parent in (child-pays-for-parent). Packages go in
    /// parents-first, within `max_bytes`. Only the best-paying part of the pool is
    /// examined (about twice what fits), found through the rate index.
    pub fn template(&self, max_bytes: usize) -> Template {
        // The unchosen part of `txid`'s ancestor package, with its fee and size.
        let package = |txid: &Hash256, chosen: &HashSet<Hash256>| -> (Vec<Hash256>, u64, usize) {
            let members: Vec<Hash256> = self.collect(&HashSet::from([*txid]), |e| &e.parents).into_iter().filter(|h| !chosen.contains(h)).collect();
            let fee = members.iter().filter_map(|h| self.entries.get(h)).map(|e| e.fee).sum();
            let size = members.iter().filter_map(|h| self.entries.get(h)).map(|e| e.size).sum();
            (members, fee, size)
        };
        let mut chosen: HashSet<Hash256> = HashSet::new();
        let mut version: HashMap<Hash256, u32> = HashMap::new();
        // max-heap by package rate; older first among equals
        let mut heap: BinaryHeap<(u128, Reverse<u64>, Hash256, u32)> = BinaryHeap::new();
        let mut seeded = 0usize;
        for key in self.by_rate.iter().rev() {
            let (_, fee, size) = package(&key.txid, &chosen);
            heap.push((rate_of(fee, size), Reverse(key.seq), key.txid, 0));
            version.insert(key.txid, 0);
            seeded += self.entries[&key.txid].size;
            if seeded >= max_bytes.saturating_mul(2) {
                break;
            }
        }
        let mut out = Template::default();
        while let Some((_, _, txid, v)) = heap.pop() {
            if chosen.contains(&txid) || version.get(&txid) != Some(&v) {
                continue; // already taken, or a stale price
            }
            let (members, fee, size) = package(&txid, &chosen);
            if out.bytes + size > max_bytes {
                continue; // this package does not fit; smaller ones still may
            }
            // Parents before children inside the package.
            let in_pkg: HashSet<Hash256> = members.iter().copied().collect();
            let mut ordered: Vec<Hash256> = Vec::with_capacity(members.len());
            let mut placed: HashSet<Hash256> = HashSet::new();
            let mut sorted = members.clone();
            sorted.sort_by_key(|h| self.entries[h].seq);
            while ordered.len() < members.len() {
                let before = ordered.len();
                for h in &sorted {
                    if !placed.contains(h) && self.entries[h].parents.iter().all(|p| placed.contains(p) || !in_pkg.contains(p)) {
                        placed.insert(*h);
                        ordered.push(*h);
                    }
                }
                if ordered.len() == before {
                    break; // cannot happen: dependencies are acyclic
                }
            }
            for h in &ordered {
                chosen.insert(*h);
                out.txs.push(self.entries[h].tx.clone());
            }
            out.fees += fee;
            out.bytes += size;
            // Descendants of what was just chosen now need less to get in: re-price them.
            for h in &ordered {
                for d in self.collect(&HashSet::from([*h]), |e| &e.children) {
                    if chosen.contains(&d) {
                        continue;
                    }
                    let (_, dfee, dsize) = package(&d, &chosen);
                    let nv = version.get(&d).map_or(0, |x| x + 1);
                    version.insert(d, nv);
                    heap.push((rate_of(dfee, dsize), Reverse(self.entries[&d].seq), d, nv));
                }
            }
        }
        out
    }

    /// `template` with room left for the nonblock header and coinbase.
    pub fn template_for_next(&self) -> Template {
        self.template(self.cfg.nonblock_bytes.saturating_sub(TEMPLATE_RESERVE))
    }

    /// Internal consistency of the bookkeeping; used by tests and debugging.
    pub fn check_consistency(&self) -> Result<(), String> {
        let mut bytes = 0usize;
        let mut spent = 0usize;
        for (txid, e) in &self.entries {
            bytes += e.size;
            if e.tx.txid() != *txid {
                return Err("entry stored under the wrong txid".into());
            }
            for p in &e.parents {
                let pe = self.entries.get(p).ok_or("dangling parent")?;
                if !pe.children.contains(txid) {
                    return Err("parent does not list its child".into());
                }
            }
            for c in &e.children {
                let ce = self.entries.get(c).ok_or("dangling child")?;
                if !ce.parents.contains(txid) {
                    return Err("child does not list its parent".into());
                }
            }
            for i in &e.tx.inputs {
                if self.spent.get(&i.prevout) != Some(txid) {
                    return Err("spent index disagrees with an input".into());
                }
                spent += 1;
                if self.entries.contains_key(&i.prevout.txid) != e.parents.contains(&i.prevout.txid) {
                    return Err("parents set does not match the inputs".into());
                }
            }
        }
        if self.by_rate.len() != self.entries.len() {
            return Err("rate index and entries differ in size".into());
        }
        for k in &self.by_rate {
            let e = self.entries.get(&k.txid).ok_or("rate index points at a missing entry")?;
            if k.rate != rate_of(e.fee, e.size) || k.seq != e.seq {
                return Err("rate index key is stale".into());
            }
        }
        if self.by_desc.len() != self.entries.len() {
            return Err("descendant index and entries differ in size".into());
        }
        for (txid, e) in &self.entries {
            let below = self.collect(&e.children, |x| &x.children);
            let fee = e.fee + below.iter().map(|d| self.entries[d].fee).sum::<u64>();
            let size = e.size + below.iter().map(|d| self.entries[d].size).sum::<usize>();
            if (fee, size) != (e.desc_fee, e.desc_size) {
                return Err("descendant totals are stale".into());
            }
            if !self.by_desc.contains(&RateKey { rate: rate_of(fee, size), seq: e.seq, txid: *txid }) {
                return Err("descendant index key is stale".into());
            }
        }
        if bytes != self.bytes || spent != self.spent.len() {
            return Err("byte or spent-index totals are off".into());
        }
        Ok(())
    }

    // ───────────── persistence ─────────────

    /// Write the mempool (checksummed, atomically replaced) so it survives a restart.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        // Parents before children (by dependency, not by insertion number).
        let mut by_seq: Vec<(&Hash256, &Entry)> = self.entries.iter().collect();
        by_seq.sort_by_key(|(_, e)| e.seq);
        let mut order: Vec<&Entry> = Vec::with_capacity(by_seq.len());
        let mut emitted: HashSet<Hash256> = HashSet::new();
        while order.len() < by_seq.len() {
            let before = order.len();
            for (h, e) in &by_seq {
                if !emitted.contains(*h) && e.parents.iter().all(|p| emitted.contains(p)) {
                    emitted.insert(**h);
                    order.push(e);
                }
            }
            if order.len() == before {
                break; // cannot happen: dependencies are acyclic
            }
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(FILE_MAGIC);
        buf.extend_from_slice(&FILE_VERSION.to_le_bytes());
        write_varint(&mut buf, order.len() as u64);
        for e in order {
            let bytes = e.tx.encode();
            buf.extend_from_slice(&e.added_at.to_le_bytes());
            buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&bytes);
        }
        let sum = sha256d(&buf);
        buf.extend_from_slice(&sum);
        let tmp = path.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&buf)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            crate::storage::sync_dir(dir)?;
        }
        Ok(())
    }

    /// Read a saved mempool; every transaction is validated again against the
    /// current chain, so stale ones are dropped. Returns how many were kept.
    /// A missing file is fine (0); a damaged file is an error and is ignored by
    /// callers (a mempool is only a cache).
    pub fn load(&mut self, path: &Path, chain: &Chain, now: u64) -> std::io::Result<usize> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
        if bytes.len() < 4 + 4 + 1 + 32 {
            return Err(bad("mempool file too short"));
        }
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        if sha256d(body) != sum {
            return Err(bad("mempool file checksum mismatch"));
        }
        let mut r = Reader::new(body);
        if r.array::<4>().map_err(|_| bad("magic"))? != *FILE_MAGIC || r.u32().map_err(|_| bad("version"))? != FILE_VERSION {
            return Err(bad("unknown mempool file format"));
        }
        let n = r.count(12).map_err(|_| bad("count"))?;
        let mut txs = Vec::new();
        for _ in 0..n {
            let added_at = r.u64().map_err(|_| bad("entry"))?;
            let len = r.u32().map_err(|_| bad("entry"))? as usize;
            let mut raw = Vec::with_capacity(len.min(r.remaining()));
            for _ in 0..len {
                raw.push(r.u8().map_err(|_| bad("entry"))?);
            }
            let tx = Transaction::decode(&raw).map_err(|_| bad("transaction"))?;
            txs.push((tx, added_at.min(now)));
        }
        r.finish().map_err(|_| bad("trailing data"))?;
        Ok(self.accept_in_order(chain, txs))
    }
}
