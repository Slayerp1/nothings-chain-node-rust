//! On-disk storage, Bitcoin-style, no JSON, built for long chains.
//!
//! ```text
//! <datadir>/
//!   node.lock                    exclusive lock, one node per datadir
//!   chainstate.redb              one atomic DB: header index, UTXO set, best tip
//!   nonblocks/
//!     xor.dat                    8-byte obfuscation key (random, created once)
//!     nonblk00000.dat            [magic 4][len u32][nonblock bytes]            append-only
//!     nonrev00000.dat            [magic 4][len u32][undo bytes][sha256d 32]    append-only
//! ```
//!
//! * Memory holds headers and the UTXO set only. Full nonblocks and undo data
//!   are read on demand through byte-budgeted LRU caches.
//! * Data files are XOR-obfuscated with `xor.dat` (as in recent Bitcoin Core):
//!   not encryption, it only stops antivirus scanners and accidental parsers
//!   from tripping over arbitrary on-chain bytes.
//! * Optional pruning deletes whole old files once every nonblock in them is
//!   deeper than `prune_keep` below the tip. Headers, UTXO set and the recent
//!   nonblocks stay; reorgs deeper than the pruned data are refused.
//! * Write order for every accepted nonblock: append data and undo (fsync) ->
//!   one atomic database commit (index records, UTXO diff, best tip, prune
//!   horizon) -> only then delete pruned files. A crash at any point leaves a
//!   database that matches a real chain state; stray bytes are harmless.

use crate::cache::Lru;
use crate::chain::{AppliedChange, Backing, BackingError, Chain, ChainError, ChainEvent, EntryData, Outcome, Undo, UtxoEntry};
use crate::codec::{DecodeError, Reader, write_varint};
use crate::hash::{Hash256, sha256d};
use crate::nonblock::{HEADER_SIZE, Nonblock, NonblockHeader};
use crate::params::Params;
use crate::pow::Work;
use crate::tx::{OutPoint, TxOut};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

const INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("index");
const UTXO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxo");
const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
/// Active chain: height (8 bytes big-endian) -> nonblock hash.
const ACTIVE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("active");
const BEST_KEY: &[u8] = b"best";
const UTXO_COUNT_KEY: &[u8] = b"utxo_count";
const NONBLOCK_COUNT_KEY: &[u8] = b"nonblock_count";
const FILE_STATS_KEY: &[u8] = b"file_stats";
const PRUNED_KEY: &[u8] = b"pruned_below";
const RECORD_HEADER: u64 = 8; // magic + length
const MAX_RECORD_BYTES: u32 = 64 * 1024 * 1024;
const NO_UNDO: u32 = u32::MAX;
const XOR_FILE: &str = "xor.dat";
const DB_FILE: &str = "chainstate.redb";
const REINDEX_DB_FILE: &str = "chainstate.reindex.redb";

/// Address index: `lock || outpoint` -> UTXO entry, one row per unspent output, written in the
/// same atomic commit as the UTXO table.
const ADDR: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addr");
/// The best tip the address index was written for. If it differs from the best tip (a database
/// from before the index, or one an older program wrote to since), the index is rebuilt.
const ADDR_TIP_KEY: &[u8] = b"addr_tip";

fn addr_key(lock: &Hash256, op: &OutPoint) -> [u8; 68] {
    let mut k = [0u8; 68];
    k[..32].copy_from_slice(lock);
    k[32..].copy_from_slice(&outpoint_key(op));
    k
}

/// fsync a directory so a create or rename inside it survives a crash. Windows cannot open a
/// directory like a file (it answers "access denied") and offers no equivalent, so there it
/// does nothing.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let _ = dir;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        File::open(dir)?.sync_all()
    }
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(String),
    #[error("corrupt data: {0} (try --reindex)")]
    Corrupt(String),
    #[error("data directory is locked by another process")]
    Locked,
    #[error("data directory belongs to a different chain or to an older, incompatible version (genesis mismatch); choose another folder")]
    WrongGenesis,
    #[error("invalid storage configuration: {0}")]
    Config(String),
    #[error("this data directory was pruned; it cannot be reindexed (resync instead)")]
    Pruned,
    #[error(transparent)]
    Chain(#[from] ChainError),
}

fn db<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Db(e.to_string())
}
fn corrupt(msg: impl Into<String>) -> StoreError {
    StoreError::Corrupt(msg.into())
}
impl From<DecodeError> for StoreError {
    fn from(e: DecodeError) -> Self {
        corrupt(format!("decode: {e}"))
    }
}

/// Result of `PersistentChain::accept_nonblock`.
#[derive(Debug, Error)]
pub enum AcceptError {
    /// Consensus rejected the nonblock; state on disk and in memory is consistent.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// Disk failure. Memory and disk may disagree: stop and reopen the node.
    #[error("fatal storage error: {0}")]
    Store(#[from] StoreError),
}

#[derive(Clone, Debug)]
pub struct StoreConfig {
    /// Rotate data files at this size.
    pub max_file_bytes: u64,
    /// Byte budget of the in-memory nonblock cache.
    pub nonblock_cache_bytes: usize,
    /// Byte budget of the in-memory undo cache.
    pub undo_cache_bytes: usize,
    /// Byte budget of the in-memory UTXO read cache.
    pub utxo_cache_bytes: usize,
    /// Byte budget of redb's own page cache (its default is 1 GiB).
    pub db_cache_bytes: usize,
    /// `Some(n)`: keep at least the last `n` nonblocks, delete older files.
    /// Must be at least `2 * coinbase_maturity`. `None`: keep everything.
    pub prune_keep: Option<u64>,
    /// On open, re-read and verify this many of the newest active nonblocks.
    pub verify_recent: u64,
    /// How many of the newest active-chain hashes stay in memory (the rest are read from disk).
    pub active_window: usize,
    /// Obfuscate data files with a random key (new directories only).
    pub obfuscate: bool,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 128 * 1024 * 1024,
            nonblock_cache_bytes: 64 * 1024 * 1024,
            undo_cache_bytes: 32 * 1024 * 1024,
            utxo_cache_bytes: 128 * 1024 * 1024,
            db_cache_bytes: 64 * 1024 * 1024,
            prune_keep: None,
            verify_recent: 288,
            active_window: crate::chain::ACTIVE_WINDOW,
            obfuscate: true,
        }
    }
}

/// Snapshot of cache and I/O counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub nonblocks_cached: usize,
    pub nonblock_cache_bytes: usize,
    pub undos_cached: usize,
    pub undo_cache_bytes: usize,
    /// Nonblock bodies read from disk since the process started.
    pub nonblock_disk_reads: u64,
    pub undo_disk_reads: u64,
    /// UTXO entries currently cached, and their approximate bytes.
    pub utxos_cached: usize,
    pub utxo_cache_bytes: usize,
    /// UTXO lookups that went to the database.
    pub utxo_disk_reads: u64,
}

// ───────────── records ─────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loc {
    file: u32,
    /// Offset of the payload (just after the 8-byte record header).
    offset: u64,
    len: u32,
}

const FLAG_INVALID: u8 = 1;
const FLAG_DATA_PRUNED: u8 = 2;
const FLAG_UNDO_PRUNED: u8 = 4;

#[derive(Clone, Debug)]
struct IndexRecord {
    header: NonblockHeader,
    height: u64,
    /// Cumulative chain work up to and including this nonblock.
    work: Work,
    flags: u8,
    data: Loc,
    undo: Option<Loc>,
}

const INDEX_RECORD_LEN: usize = HEADER_SIZE + 8 + 32 + 1 + 4 + 8 + 4 + 4 + 8 + 4;

impl IndexRecord {
    fn entry(&self) -> EntryData {
        EntryData {
            prev: self.header.prev,
            time: self.header.time,
            bits: self.header.bits,
            version: self.header.version,
            height: self.height,
            work: self.work,
            invalid: self.flags & FLAG_INVALID != 0,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(INDEX_RECORD_LEN);
        o.extend_from_slice(&self.header.encode());
        o.extend_from_slice(&self.height.to_le_bytes());
        o.extend_from_slice(&self.work.to_be_bytes());
        o.push(self.flags);
        o.extend_from_slice(&self.data.file.to_le_bytes());
        o.extend_from_slice(&self.data.offset.to_le_bytes());
        o.extend_from_slice(&self.data.len.to_le_bytes());
        let u = self.undo.unwrap_or(Loc { file: NO_UNDO, offset: 0, len: 0 });
        o.extend_from_slice(&u.file.to_le_bytes());
        o.extend_from_slice(&u.offset.to_le_bytes());
        o.extend_from_slice(&u.len.to_le_bytes());
        o
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let header = NonblockHeader::read(&mut r)?;
        let height = r.u64()?;
        let work = Work::from_be_bytes(r.array()?);
        let flags = r.u8()?;
        let data = Loc { file: r.u32()?, offset: r.u64()?, len: r.u32()? };
        let (uf, uo, ul) = (r.u32()?, r.u64()?, r.u32()?);
        r.finish()?;
        let undo = (uf != NO_UNDO).then_some(Loc { file: uf, offset: uo, len: ul });
        Ok(Self { header, height, work, flags, data, undo })
    }
}

fn outpoint_key(op: &OutPoint) -> [u8; 36] {
    let mut k = [0u8; 36];
    k[..32].copy_from_slice(&op.txid);
    k[32..].copy_from_slice(&op.vout.to_le_bytes());
    k
}
fn outpoint_from(k: &[u8]) -> Result<OutPoint, StoreError> {
    let k: [u8; 36] = k.try_into().map_err(|_| corrupt("utxo key length"))?;
    Ok(OutPoint { txid: k[..32].try_into().unwrap(), vout: u32::from_le_bytes(k[32..].try_into().unwrap()) })
}
fn entry_bytes(e: &UtxoEntry) -> [u8; 49] {
    let mut v = [0u8; 49];
    v[..8].copy_from_slice(&e.out.value.to_le_bytes());
    v[8..40].copy_from_slice(&e.out.lock);
    v[40..48].copy_from_slice(&e.height.to_le_bytes());
    v[48] = u8::from(e.coinbase);
    v
}
fn entry_from(v: &[u8]) -> Result<UtxoEntry, StoreError> {
    let v: [u8; 49] = v.try_into().map_err(|_| corrupt("utxo value length"))?;
    Ok(UtxoEntry {
        out: TxOut { value: u64::from_le_bytes(v[..8].try_into().unwrap()), lock: v[8..40].try_into().unwrap() },
        height: u64::from_le_bytes(v[40..48].try_into().unwrap()),
        coinbase: v[48] != 0,
    })
}

fn encode_undo(u: &Undo) -> Vec<u8> {
    let mut o = Vec::new();
    for list in [&u.spent, &u.created] {
        write_varint(&mut o, list.len() as u64);
        for (op, e) in list {
            o.extend_from_slice(&outpoint_key(op));
            o.extend_from_slice(&entry_bytes(e));
        }
    }
    o
}
fn decode_undo(bytes: &[u8]) -> Result<Undo, StoreError> {
    let mut r = Reader::new(bytes);
    let mut lists = [Vec::new(), Vec::new()];
    for list in &mut lists {
        let n = r.count(36 + 49)?;
        for _ in 0..n {
            let op = outpoint_from(&r.array::<36>()?)?;
            let e = entry_from(&r.array::<49>()?)?;
            list.push((op, e));
        }
    }
    r.finish()?;
    let [spent, created] = lists;
    Ok(Undo { spent, created })
}

fn hex(h: &Hash256) -> String {
    h.iter().rev().map(|b| format!("{b:02x}")).collect()
}

// ───────────── obfuscation and numbered files ─────────────

fn xor_in_place(buf: &mut [u8], key: &[u8; 8], pos: u64) {
    if key == &[0u8; 8] {
        return;
    }
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= key[((pos + i as u64) % 8) as usize];
    }
}

fn file_path(dir: &Path, prefix: &str, no: u32) -> PathBuf {
    dir.join(format!("{prefix}{no:05}.dat"))
}

fn list_files(dir: &Path, prefix: &str) -> Result<Vec<u32>, StoreError> {
    let mut nums = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(n) = name.strip_prefix(prefix).and_then(|n| n.strip_suffix(".dat")).and_then(|n| n.parse::<u32>().ok()) {
            nums.push(n);
        }
    }
    nums.sort_unstable();
    Ok(nums)
}

struct FileSeq {
    prefix: &'static str,
    file_no: u32,
    size: u64,
}

/// Length of the leading run of well-formed records in a file, found by
/// streaming over record headers only (constant memory, however big the file),
/// plus the file's size.
fn valid_prefix_of_file(path: &Path, magic: [u8; 4], key: &[u8; 8], trailer: usize) -> Result<(u64, u64), StoreError> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut r = std::io::BufReader::with_capacity(64 * 1024, f);
    let mut pos = 0u64;
    while pos + RECORD_HEADER <= size {
        let mut h = [0u8; 8];
        r.read_exact(&mut h)?;
        xor_in_place(&mut h, key, pos);
        if h[..4] != magic {
            break;
        }
        let len = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let end = pos + RECORD_HEADER + u64::from(len) + trailer as u64;
        if len > MAX_RECORD_BYTES || end > size {
            break;
        }
        r.seek_relative(i64::from(len) + trailer as i64)?;
        pos = end;
    }
    Ok((pos, size))
}

impl FileSeq {
    /// Resume after the last file. If its tail is not a clean record boundary
    /// (a crash tore the last write), start a NEW file so good data is never
    /// appended behind garbage.
    fn open(dir: &Path, prefix: &'static str, magic: [u8; 4], key: &[u8; 8], trailer: usize) -> Result<Self, StoreError> {
        let Some(&last) = list_files(dir, prefix)?.last() else {
            return Ok(Self { prefix, file_no: 0, size: 0 });
        };
        let (valid, size) = valid_prefix_of_file(&file_path(dir, prefix, last), magic, key, trailer)?;
        if valid == size { Ok(Self { prefix, file_no: last, size }) } else { Ok(Self { prefix, file_no: last + 1, size: 0 }) }
    }

    #[allow(clippy::too_many_arguments)]
    fn append(&mut self, dir: &Path, magic: [u8; 4], key: &[u8; 8], payload: &[u8], trailer: &[u8], max: u64, sync: bool) -> Result<Loc, StoreError> {
        let len = u32::try_from(payload.len()).map_err(|_| corrupt("record too large"))?;
        let total = RECORD_HEADER + u64::from(len) + trailer.len() as u64;
        if self.size > 0 && self.size + total > max {
            self.file_no += 1;
            self.size = 0;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(file_path(dir, self.prefix, self.file_no))?;
        let mut buf = Vec::with_capacity(total as usize);
        buf.extend_from_slice(&magic);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(payload);
        buf.extend_from_slice(trailer);
        xor_in_place(&mut buf, key, self.size);
        f.write_all(&buf)?;
        if sync {
            f.sync_all()?;
        }
        let loc = Loc { file: self.file_no, offset: self.size + RECORD_HEADER, len };
        self.size += total;
        Ok(loc)
    }
}

fn read_record(dir: &Path, prefix: &str, magic: [u8; 4], key: &[u8; 8], loc: Loc, trailer: usize) -> Result<Vec<u8>, StoreError> {
    let mut f = File::open(file_path(dir, prefix, loc.file))?;
    let start = loc.offset - RECORD_HEADER;
    f.seek(SeekFrom::Start(start))?;
    // `loc` comes from the database: a damaged one must not make us allocate gigabytes.
    if loc.len > MAX_RECORD_BYTES {
        return Err(corrupt(format!("record of {} bytes in {prefix}{:05}.dat is larger than any record", loc.len, loc.file)));
    }
    let mut buf = vec![0u8; RECORD_HEADER as usize + loc.len as usize + trailer];
    f.read_exact(&mut buf)?;
    xor_in_place(&mut buf, key, start);
    if buf[..4] != magic || u32::from_le_bytes(buf[4..8].try_into().unwrap()) != loc.len {
        return Err(corrupt(format!("record header mismatch in {prefix}{:05}.dat", loc.file)));
    }
    Ok(buf.split_off(RECORD_HEADER as usize))
}

fn check_nonblock(nb: &Nonblock, hash: &Hash256, header: &NonblockHeader) -> Result<(), StoreError> {
    if nb.header.hash() != *hash || nb.header != *header || nb.compute_merkle_root() != Some(nb.header.merkle_root) {
        return Err(corrupt(format!("nonblock {} fails its integrity check", hex(hash))));
    }
    Ok(())
}

fn split_undo(raw: &[u8], len: u32, hash: &Hash256) -> Result<Undo, StoreError> {
    let (payload, sum) = raw.split_at(len as usize);
    if sha256d(payload) != sum {
        return Err(corrupt(format!("undo checksum mismatch for {}", hex(hash))));
    }
    decode_undo(payload)
}

/// Where a nonblock found by scanning lives (reindex).
struct Scanned {
    hash: Hash256,
    loc: Loc,
}

/// All well-formed records in the `nonblk` files, in file order. Scanning of a
/// file stops at its first malformed record (a torn tail after a crash).
fn scan_nonblocks(dir: &Path, magic: [u8; 4], key: &[u8; 8]) -> Result<Vec<Scanned>, StoreError> {
    let mut out = Vec::new();
    for no in list_files(dir, "nonblk")? {
        let mut bytes = fs::read(file_path(dir, "nonblk", no))?;
        xor_in_place(&mut bytes, key, 0);
        let mut pos = 0usize;
        while pos + 8 <= bytes.len() {
            let parsed = (bytes[pos..pos + 4] == magic)
                .then(|| u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()))
                .filter(|len| *len <= MAX_RECORD_BYTES && pos + 8 + *len as usize <= bytes.len())
                .and_then(|len| {
                    let end = pos + 8 + len as usize;
                    Nonblock::decode(&bytes[pos + 8..end]).ok().map(|nb| (nb, len, end))
                });
            match parsed {
                Some((nb, len, end)) => {
                    out.push(Scanned { hash: nb.header.hash(), loc: Loc { file: no, offset: (pos + 8) as u64, len } });
                    pos = end;
                }
                None => {
                    // Garbage (torn write): resynchronise on the next magic, as Bitcoin does.
                    match bytes[pos + 1..].windows(4).position(|w| w == magic) {
                        Some(off) => pos += 1 + off,
                        None => break,
                    }
                }
            }
        }
    }
    Ok(out)
}

// ───────────── file store (the Backing) ─────────────
//
// Index records live in the database, NOT in memory: the chain tree already
// keeps the compact per-nonblock data it needs, and this layer only needs a
// record when it reads a body or an undo record from disk. Recent and
// not-yet-committed records are kept in small structures.
//
// Lock discipline (so readers never queue behind disk I/O):
//   * `writers` is held while appending a record (single writer), nothing else.
//   * `meta`, the caches and `writers` are otherwise held for a few instructions.
//   * No lock of any kind is held while reading a record from disk or from the
//     database.
//   * Order when more than one is needed: writers -> meta -> caches.

/// Approximate in-memory cost of one cached index record.
const RECORD_CACHE_ENTRY_BYTES: usize = 192;
const RECORD_CACHE_BYTES: usize = 16 * 1024 * 1024;

struct Meta {
    /// Records changed since the last commit (authoritative over the database).
    pending: HashMap<Hash256, IndexRecord>,
    /// Records handed to a commit that has not finished yet.
    inflight: HashMap<Hash256, IndexRecord>,
    /// Highest nonblock height stored in each file.
    blk_max: HashMap<u32, u64>,
    rev_max: HashMap<u32, u64>,
    pruned_below: u64,
}

/// Append side of the data files.
struct Writers {
    blk: FileSeq,
    rev: FileSeq,
    /// Reindex only: nonblocks already on disk, reused instead of re-appended.
    preloc: HashMap<Hash256, Loc>,
    /// Skip the per-record fsync; `flush_sync` syncs everything touched at once.
    defer_sync: bool,
    unsynced: HashSet<(&'static str, u32)>,
}

struct Files {
    files: PathBuf,
    magic: [u8; 4],
    key: [u8; 8],
    cfg: StoreConfig,
    db: Arc<Database>,
    meta: RwLock<Meta>,
    writers: Mutex<Writers>,
    rec_cache: Mutex<Lru<Hash256, IndexRecord>>,
    /// Bumped whenever a record changes; a reader that read the database before
    /// the bump must not cache what it read (it may already be stale).
    rec_generation: AtomicU64,
    nb_cache: Mutex<Lru<Hash256, Arc<Nonblock>>>,
    undo_cache: Mutex<Lru<Hash256, Arc<Undo>>>,
    nb_reads: AtomicU64,
    undo_reads: AtomicU64,
    utxo_reads: AtomicU64,
}

struct PrunePlan {
    blk: Vec<u32>,
    rev: Vec<u32>,
}

impl Files {
    fn open(dir: &Path, magic: [u8; 4], cfg: StoreConfig, db: Arc<Database>) -> Result<Self, StoreError> {
        let files = dir.join("nonblocks");
        fs::create_dir_all(&files)?;
        let key_path = files.join(XOR_FILE);
        let has_data = !list_files(&files, "nonblk")?.is_empty();
        let key = if key_path.exists() {
            fs::read(&key_path)?.try_into().map_err(|_| corrupt("xor.dat must be 8 bytes"))?
        } else if cfg.obfuscate && !has_data {
            let mut k = [0u8; 8];
            while k == [0u8; 8] {
                getrandom::fill(&mut k).map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
            }
            let mut f = File::create(&key_path)?;
            f.write_all(&k)?;
            f.sync_all()?;
            sync_dir(&files)?; // the key must survive any crash
            k
        } else {
            [0u8; 8] // existing unobfuscated directory, or obfuscation disabled
        };
        let blk = FileSeq::open(&files, "nonblk", magic, &key, 0)?;
        let rev = FileSeq::open(&files, "nonrev", magic, &key, 32)?;
        Ok(Self {
            files,
            magic,
            key,
            db,
            meta: RwLock::new(Meta { pending: HashMap::new(), inflight: HashMap::new(), blk_max: HashMap::new(), rev_max: HashMap::new(), pruned_below: 0 }),
            writers: Mutex::new(Writers { blk, rev, preloc: HashMap::new(), defer_sync: false, unsynced: HashSet::new() }),
            rec_cache: Mutex::new(Lru::new(RECORD_CACHE_BYTES)),
            rec_generation: AtomicU64::new(0),
            nb_cache: Mutex::new(Lru::new(cfg.nonblock_cache_bytes)),
            undo_cache: Mutex::new(Lru::new(cfg.undo_cache_bytes)),
            nb_reads: AtomicU64::new(0),
            undo_reads: AtomicU64::new(0),
            utxo_reads: AtomicU64::new(0),
            cfg,
        })
    }

    fn meta_r(&self) -> std::sync::RwLockReadGuard<'_, Meta> {
        self.meta.read().expect("meta lock poisoned")
    }
    fn meta_w(&self) -> std::sync::RwLockWriteGuard<'_, Meta> {
        self.meta.write().expect("meta lock poisoned")
    }
    fn writers(&self) -> std::sync::MutexGuard<'_, Writers> {
        self.writers.lock().expect("writers lock poisoned")
    }

    /// Skip per-record fsync from now on (group commit / reindex).
    fn set_defer_sync(&self, on: bool) {
        self.writers().defer_sync = on;
    }

    /// fsync every data file touched since the last flush, and the directory.
    fn flush_sync(&self) -> Result<(), StoreError> {
        let touched: Vec<(&'static str, u32)> = self.writers().unsynced.drain().collect();
        if touched.is_empty() {
            return Ok(());
        }
        for (prefix, no) in touched {
            OpenOptions::new().append(true).open(file_path(&self.files, prefix, no))?.sync_all()?;
        }
        sync_dir(&self.files)?;
        Ok(())
    }

    /// Remember per-file height maxima and the prune horizon (once, at open).
    fn set_stats(&self, blk_max: HashMap<u32, u64>, rev_max: HashMap<u32, u64>, pruned_below: u64) {
        let mut m = self.meta_w();
        m.blk_max = blk_max;
        m.rev_max = rev_max;
        m.pruned_below = pruned_below;
    }

    /// Delete data files a crash left behind: files pruned in a commit that went through
    /// just before the process died (their deletion comes after the commit), and old undo
    /// files from a reindex interrupted between the swap and their deletion. Such files
    /// are older than every file the database still knows; nothing points into them.
    /// Data files go only once something was pruned (`pruned_below > 0`): without
    /// pruning, every file from the first on holds part of the chain.
    fn remove_leftover_files(&self) -> Result<(), StoreError> {
        let (blk_min, rev_min, pruned) = {
            let m = self.meta_r();
            (m.blk_max.keys().min().copied(), m.rev_max.keys().min().copied(), m.pruned_below > 0)
        };
        let mut removed = false;
        for (prefix, min, allowed) in [("nonblk", blk_min, pruned), ("nonrev", rev_min, true)] {
            let Some(min) = min.filter(|_| allowed) else { continue };
            for no in list_files(&self.files, prefix)? {
                if no < min {
                    fs::remove_file(file_path(&self.files, prefix, no))?;
                    removed = true;
                }
            }
        }
        if removed {
            sync_dir(&self.files)?;
        }
        Ok(())
    }

    /// Look an index record up: uncommitted changes, cache, then the database.
    fn record(&self, hash: &Hash256) -> Result<Option<IndexRecord>, StoreError> {
        {
            let m = self.meta_r();
            if let Some(r) = m.pending.get(hash).or_else(|| m.inflight.get(hash)) {
                return Ok(Some(r.clone()));
            }
        }
        let hit = self.rec_cache.lock().expect("cache lock").get(hash);
        if hit.is_some() {
            return Ok(hit);
        }
        let generation = self.rec_generation.load(Ordering::Acquire);
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(INDEX).map_err(db)?;
        let found = t.get(hash.as_slice()).map_err(db)?;
        let Some(v) = found else { return Ok(None) };
        let rec = IndexRecord::decode(v.value())?;
        let mut cache = self.rec_cache.lock().expect("cache lock");
        if self.rec_generation.load(Ordering::Acquire) == generation {
            cache.put(*hash, rec.clone(), RECORD_CACHE_ENTRY_BYTES);
        }
        Ok(Some(rec))
    }

    fn set_record(&self, hash: &Hash256, rec: IndexRecord) {
        self.rec_generation.fetch_add(1, Ordering::AcqRel);
        self.rec_cache.lock().expect("cache lock").remove(hash);
        self.meta_w().pending.insert(*hash, rec);
    }

    /// Visit every index record: database rows overlaid with uncommitted
    /// changes. One streaming pass (nothing O(chain) is held); audits and
    /// pruning only.
    fn for_each_record(&self, mut f: impl FnMut(Hash256, IndexRecord) -> Result<(), StoreError>) -> Result<(), StoreError> {
        let overrides: HashMap<Hash256, IndexRecord> = {
            let m = self.meta_r();
            m.inflight.iter().chain(m.pending.iter()).map(|(h, r)| (*h, r.clone())).collect()
        };
        {
            let r = self.db.begin_read().map_err(db)?;
            let t = r.open_table(INDEX).map_err(db)?;
            for item in t.iter().map_err(db)? {
                let (k, v) = item.map_err(db)?;
                let hash: Hash256 = k.value().try_into().map_err(|_| corrupt("index key length"))?;
                if overrides.contains_key(&hash) {
                    continue;
                }
                f(hash, IndexRecord::decode(v.value())?)?;
            }
        }
        for (h, r) in overrides {
            f(h, r)?;
        }
        Ok(())
    }

    /// Best tip as of the last commit.
    fn committed_best(&self) -> Result<Option<Hash256>, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        let v = t.get(BEST_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map_err(|_| corrupt("best tip length"))).transpose()
    }

    /// Active-chain hash at `height` as of the last commit.
    fn committed_hash_at(&self, height: u64) -> Result<Option<Hash256>, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(ACTIVE).map_err(db)?;
        let v = t.get(height.to_be_bytes().as_slice()).map_err(db)?;
        v.map(|g| g.value().try_into().map_err(|_| corrupt("active hash length"))).transpose()
    }

    fn encoded_stats(&self) -> Vec<u8> {
        let m = self.meta_r();
        encode_stats(&m.blk_max, &m.rev_max)
    }

    fn read_nonblock_from_disk(&self, hash: &Hash256, rec: &IndexRecord) -> Result<Nonblock, StoreError> {
        let bytes = read_record(&self.files, "nonblk", self.magic, &self.key, rec.data, 0)?;
        let nb = Nonblock::decode(&bytes)?;
        check_nonblock(&nb, hash, &rec.header)?;
        Ok(nb)
    }

    fn read_undo_from_disk(&self, hash: &Hash256, loc: Loc) -> Result<Undo, StoreError> {
        let raw = read_record(&self.files, "nonrev", self.magic, &self.key, loc, 32)?;
        split_undo(&raw, loc.len, hash)
    }

    /// Re-read a record from disk, bypassing caches (integrity audits).
    fn verify_on_disk(&self, hash: &Hash256, check_undo: bool) -> Result<(), StoreError> {
        let rec = self.record(hash)?.ok_or_else(|| corrupt("record missing"))?;
        self.verify_record(hash, &rec, check_undo)
    }

    fn verify_record(&self, hash: &Hash256, rec: &IndexRecord, check_undo: bool) -> Result<(), StoreError> {
        if rec.flags & FLAG_DATA_PRUNED == 0 {
            self.read_nonblock_from_disk(hash, rec)?;
        }
        if check_undo && rec.flags & FLAG_UNDO_PRUNED == 0 {
            let loc = rec.undo.ok_or_else(|| corrupt(format!("no undo data for {}", hex(hash))))?;
            self.read_undo_from_disk(hash, loc)?;
        }
        Ok(())
    }

    fn flag_invalid(&self, hash: &Hash256) -> Result<(), StoreError> {
        if let Some(mut r) = self.record(hash)? {
            r.flags |= FLAG_INVALID;
            self.set_record(hash, r);
        }
        Ok(())
    }

    /// Hand the changed records to a commit. They stay readable (`inflight`)
    /// until `commit_done`.
    fn take_dirty(&self) -> Vec<(Hash256, Vec<u8>)> {
        let mut m = self.meta_w();
        let drained: Vec<_> = m.pending.drain().collect();
        let out = drained.iter().map(|(h, r)| (*h, r.encode())).collect();
        m.inflight.extend(drained);
        out
    }

    /// The commit succeeded: in-flight records are now in the database.
    fn commit_done(&self) {
        let drained: Vec<_> = self.meta_w().inflight.drain().collect();
        self.rec_generation.fetch_add(1, Ordering::AcqRel);
        let mut cache = self.rec_cache.lock().expect("cache lock");
        for (h, r) in drained {
            cache.put(h, r, RECORD_CACHE_ENTRY_BYTES);
        }
    }

    fn pruned_below(&self) -> u64 {
        self.meta_r().pruned_below
    }

    /// Decide which whole files are old enough to delete and mark their
    /// records pruned. Nothing is deleted until the database commit succeeds.
    fn plan_prune(&self, tip_height: u64) -> Result<Option<PrunePlan>, StoreError> {
        let Some(keep) = self.cfg.prune_keep else { return Ok(None) };
        if tip_height < keep {
            return Ok(None);
        }
        let horizon = tip_height - keep;
        let (cur_blk, cur_rev) = {
            let w = self.writers();
            (w.blk.file_no, w.rev.file_no)
        };
        let (blk, rev) = {
            let m = self.meta_r();
            let blk: Vec<u32> = m.blk_max.iter().filter(|(f, h)| **f != cur_blk && **h <= horizon).map(|(f, _)| *f).collect();
            let rev: Vec<u32> = m.rev_max.iter().filter(|(f, h)| **f != cur_rev && **h <= horizon).map(|(f, _)| *f).collect();
            (blk, rev)
        };
        if blk.is_empty() && rev.is_empty() {
            return Ok(None);
        }
        let (bset, rset): (HashSet<u32>, HashSet<u32>) = (blk.iter().copied().collect(), rev.iter().copied().collect());
        // One pass over the index: flag every record living in a doomed file.
        let mut changed: Vec<(Hash256, IndexRecord)> = Vec::new();
        self.for_each_record(|hash, mut r| {
            let mut touched = false;
            if bset.contains(&r.data.file) && r.flags & FLAG_DATA_PRUNED == 0 {
                r.flags |= FLAG_DATA_PRUNED;
                touched = true;
            }
            if r.undo.is_some_and(|u| rset.contains(&u.file)) && r.flags & FLAG_UNDO_PRUNED == 0 {
                r.flags |= FLAG_UNDO_PRUNED;
                touched = true;
            }
            if touched {
                changed.push((hash, r));
            }
            Ok(())
        })?;
        for (h, r) in changed {
            self.set_record(&h, r);
        }
        {
            let mut m = self.meta_w();
            m.pruned_below = m.pruned_below.max(horizon + 1);
            // Forget the doomed files now so the stats committed with this
            // plan never mention files that are about to disappear.
            for f in &blk {
                m.blk_max.remove(f);
            }
            for f in &rev {
                m.rev_max.remove(f);
            }
        }
        Ok(Some(PrunePlan { blk, rev }))
    }

    fn delete_pruned(&self, plan: &PrunePlan) {
        for f in &plan.blk {
            let _ = fs::remove_file(file_path(&self.files, "nonblk", *f));
        }
        for f in &plan.rev {
            let _ = fs::remove_file(file_path(&self.files, "nonrev", *f));
        }
    }

    fn stats(&self) -> CacheStats {
        let nb = self.nb_cache.lock().expect("cache lock");
        let un = self.undo_cache.lock().expect("cache lock");
        CacheStats {
            nonblocks_cached: nb.len(),
            nonblock_cache_bytes: nb.bytes(),
            undos_cached: un.len(),
            undo_cache_bytes: un.bytes(),
            nonblock_disk_reads: self.nb_reads.load(Ordering::Relaxed),
            undo_disk_reads: self.undo_reads.load(Ordering::Relaxed),
            utxo_disk_reads: self.utxo_reads.load(Ordering::Relaxed),
            ..CacheStats::default()
        }
    }
}

fn be(e: StoreError) -> BackingError {
    BackingError::Failed(e.to_string())
}

fn bdb<E: std::fmt::Display>(e: E) -> BackingError {
    BackingError::Failed(e.to_string())
}

impl Backing for Files {
    fn put_nonblock(&self, hash: &Hash256, entry: &EntryData, nb: &Arc<Nonblock>) -> Result<(), BackingError> {
        let (height, work) = (entry.height, entry.work);
        let bytes = nb.encode();
        let max = self.cfg.max_file_bytes;
        let data = {
            let mut w = self.writers();
            match w.preloc.get(hash) {
                Some(l) => *l,
                None => {
                    let sync = !w.defer_sync;
                    let loc = w.blk.append(&self.files, self.magic, &self.key, &bytes, &[], max, sync).map_err(be)?;
                    if !sync {
                        w.unsynced.insert(("nonblk", loc.file));
                    }
                    loc
                }
            }
        };
        {
            let mut m = self.meta_w();
            let e = m.blk_max.entry(data.file).or_insert(0);
            *e = (*e).max(height);
        }
        self.set_record(hash, IndexRecord { header: nb.header.clone(), height, work, flags: 0, data, undo: None });
        self.nb_cache.lock().expect("cache lock").put(*hash, nb.clone(), bytes.len());
        Ok(())
    }

    fn get_entry(&self, hash: &Hash256) -> Result<Option<EntryData>, BackingError> {
        Ok(self.record(hash).map_err(be)?.map(|r| r.entry()))
    }

    fn mark_invalid(&self, hash: &Hash256) -> Result<(), BackingError> {
        self.flag_invalid(hash).map_err(be)
    }

    fn get_nonblock(&self, hash: &Hash256) -> Result<Arc<Nonblock>, BackingError> {
        let hit = self.nb_cache.lock().expect("cache lock").get(hash);
        if let Some(nb) = hit {
            return Ok(nb);
        }
        let rec = self.record(hash).map_err(be)?.ok_or_else(|| BackingError::Failed("unknown nonblock".into()))?;
        if rec.flags & FLAG_DATA_PRUNED != 0 {
            return Err(BackingError::Pruned);
        }
        // Disk read with no lock held.
        let nb = Arc::new(self.read_nonblock_from_disk(hash, &rec).map_err(be)?);
        self.nb_reads.fetch_add(1, Ordering::Relaxed);
        self.nb_cache.lock().expect("cache lock").put(*hash, nb.clone(), rec.data.len as usize);
        Ok(nb)
    }

    fn put_undo(&self, hash: &Hash256, height: u64, undo: &Arc<Undo>) -> Result<(), BackingError> {
        let payload = encode_undo(undo);
        let max = self.cfg.max_file_bytes;
        let mut rec = self.record(hash).map_err(be)?.ok_or_else(|| BackingError::Failed("undo for unknown nonblock".into()))?;
        let loc = {
            let mut w = self.writers();
            let sync = !w.defer_sync;
            let loc = w.rev.append(&self.files, self.magic, &self.key, &payload, &sha256d(&payload), max, sync).map_err(be)?;
            if !sync {
                w.unsynced.insert(("nonrev", loc.file));
            }
            loc
        };
        {
            let mut m = self.meta_w();
            let e = m.rev_max.entry(loc.file).or_insert(0);
            *e = (*e).max(height);
        }
        rec.undo = Some(loc);
        rec.flags &= !FLAG_UNDO_PRUNED;
        self.set_record(hash, rec);
        self.undo_cache.lock().expect("cache lock").put(*hash, undo.clone(), payload.len());
        Ok(())
    }

    fn get_undo(&self, hash: &Hash256) -> Result<Arc<Undo>, BackingError> {
        let hit = self.undo_cache.lock().expect("cache lock").get(hash);
        if let Some(u) = hit {
            return Ok(u);
        }
        let rec = self.record(hash).map_err(be)?.ok_or_else(|| BackingError::Failed("unknown nonblock".into()))?;
        if rec.flags & FLAG_UNDO_PRUNED != 0 {
            return Err(BackingError::Pruned);
        }
        let loc = rec.undo.ok_or_else(|| BackingError::Failed(format!("no undo data for {}", hex(hash))))?;
        let undo = Arc::new(self.read_undo_from_disk(hash, loc).map_err(be)?);
        self.undo_reads.fetch_add(1, Ordering::Relaxed);
        self.undo_cache.lock().expect("cache lock").put(*hash, undo.clone(), loc.len as usize);
        Ok(undo)
    }

    fn available_from(&self) -> u64 {
        self.pruned_below()
    }

    fn active_hash(&self, height: u64) -> Result<Option<Hash256>, BackingError> {
        self.committed_hash_at(height).map_err(|e| BackingError::Failed(e.to_string()))
    }

    fn keeps_active_hashes(&self) -> bool {
        true
    }

    fn get_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, BackingError> {
        Ok(self.get_utxos(std::slice::from_ref(op))?.pop().flatten())
    }

    /// One read transaction for the whole batch.
    fn get_utxos(&self, ops: &[OutPoint]) -> Result<Vec<Option<UtxoEntry>>, BackingError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let r = self.db.begin_read().map_err(bdb)?;
        let t = r.open_table(UTXO).map_err(bdb)?;
        self.utxo_reads.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            let v = t.get(outpoint_key(op).as_slice()).map_err(bdb)?;
            out.push(v.map(|g| entry_from(g.value()).map_err(be)).transpose()?);
        }
        Ok(out)
    }

    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        let r = self.db.begin_read().map_err(bdb)?;
        let t = r.open_table(UTXO).map_err(bdb)?;
        let mut out = Vec::new();
        for item in t.iter().map_err(bdb)? {
            let (k, v) = item.map_err(bdb)?;
            out.push((outpoint_from(k.value()).map_err(be)?, entry_from(v.value()).map_err(be)?));
        }
        Ok(out)
    }

    fn utxos_by_lock(&self, lock: &Hash256) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        let r = self.db.begin_read().map_err(bdb)?;
        let t = r.open_table(ADDR).map_err(bdb)?;
        let first = addr_key(lock, &OutPoint { txid: [0; 32], vout: 0 });
        let mut out = Vec::new();
        for item in t.range(first.as_slice()..).map_err(bdb)? {
            let (k, v) = item.map_err(bdb)?;
            let k = k.value();
            if k.len() != 68 || k[..32] != lock[..] {
                break;
            }
            out.push((outpoint_from(&k[32..]).map_err(be)?, entry_from(v.value()).map_err(be)?));
        }
        Ok(out)
    }
}

/// Bring the address index in line with the UTXO table, unless it already is.
fn ensure_address_index(database: &Database) -> Result<(), StoreError> {
    let w = database.begin_write().map_err(db)?;
    {
        let mut meta = w.open_table(META).map_err(db)?;
        let best = meta.get(BEST_KEY).map_err(db)?.map(|g| g.value().to_vec());
        let indexed = meta.get(ADDR_TIP_KEY).map_err(db)?.map(|g| g.value().to_vec());
        let present = w.list_tables().map_err(db)?.any(|t| redb::TableHandle::name(&t) == "addr");
        if present && best == indexed {
            return Ok(()); // nothing to do; dropping the transaction aborts it
        }
        w.delete_table(ADDR).map_err(db)?;
        let utxo = w.open_table(UTXO).map_err(db)?;
        let mut addr = w.open_table(ADDR).map_err(db)?;
        for item in utxo.iter().map_err(db)? {
            let (k, v) = item.map_err(db)?;
            let (op, e) = (outpoint_from(k.value())?, entry_from(v.value())?);
            addr.insert(addr_key(&e.out.lock, &op).as_slice(), v.value()).map_err(db)?;
        }
        if let Some(best) = best {
            meta.insert(ADDR_TIP_KEY, best.as_slice()).map_err(db)?;
        }
    }
    w.commit().map_err(db)?;
    Ok(())
}

/// Highest nonblock height per data file and per undo file.
type FileStats = (HashMap<u32, u64>, HashMap<u32, u64>);

fn encode_stats(blk: &HashMap<u32, u64>, rev: &HashMap<u32, u64>) -> Vec<u8> {
    let mut o = Vec::new();
    for m in [blk, rev] {
        let mut v: Vec<_> = m.iter().collect();
        v.sort();
        write_varint(&mut o, v.len() as u64);
        for (f, h) in v {
            o.extend_from_slice(&f.to_le_bytes());
            o.extend_from_slice(&h.to_le_bytes());
        }
    }
    o
}

fn decode_stats(bytes: &[u8]) -> Result<FileStats, StoreError> {
    let mut r = Reader::new(bytes);
    let mut maps = [HashMap::new(), HashMap::new()];
    for m in &mut maps {
        let n = r.count(12)?;
        for _ in 0..n {
            m.insert(r.u32()?, r.u64()?);
        }
    }
    r.finish()?;
    let [a, b] = maps;
    Ok((a, b))
}

// ───────────── the persistent chain ─────────────

/// Scalar state committed atomically with every batch.
struct CommitMeta {
    pruned_below: u64,
    utxo_count: u64,
    nonblock_count: u64,
    /// Encoded per-file height maxima.
    stats: Vec<u8>,
}

struct Store {
    db: Arc<Database>,
    _lock: File,
    dir: PathBuf,
    commits: AtomicU64,
}

impl Store {
    fn open(dir: &Path, cache_bytes: usize) -> Result<Self, StoreError> {
        Self::open_named(dir, DB_FILE, cache_bytes)
    }

    fn open_named(dir: &Path, db_file: &str, cache_bytes: usize) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("node.lock"))?;
        lock.try_lock().map_err(|_| StoreError::Locked)?;
        let database = redb::Builder::new().set_cache_size(cache_bytes).create(dir.join(db_file)).map_err(db)?;
        let w = database.begin_write().map_err(db)?;
        for def in [INDEX, UTXO, META, ACTIVE] {
            w.open_table(def).map_err(db)?;
        }
        w.commit().map_err(db)?;
        ensure_address_index(&database)?;
        Ok(Self { db: Arc::new(database), _lock: lock, dir: dir.to_path_buf(), commits: AtomicU64::new(0) })
    }

    fn best(&self) -> Result<Option<Hash256>, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        let v = t.get(BEST_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map_err(|_| corrupt("best tip length"))).transpose()
    }

    fn pruned_below(&self) -> Result<u64, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        let v = t.get(PRUNED_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map(u64::from_le_bytes).map_err(|_| corrupt("pruned_below length"))).transpose().map(|v| v.unwrap_or(0))
    }

    /// The newest `window` rows of the active table (and the height of the first one).
    /// Older rows stay on disk and are read on demand.
    fn read_active(&self, window: usize) -> Result<(Vec<Hash256>, u64), StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(ACTIVE).map_err(db)?;
        let total = t.len().map_err(db)?;
        let base = total.saturating_sub(window as u64);
        let mut out: Vec<Hash256> = Vec::with_capacity(usize::try_from(total - base).map_err(|_| corrupt("active window too large"))?);
        for item in t.range(base.to_be_bytes().as_slice()..).map_err(db)? {
            let (k, v) = item.map_err(db)?;
            let height = u64::from_be_bytes(k.value().try_into().map_err(|_| corrupt("active key length"))?);
            if height != base + out.len() as u64 {
                return Err(corrupt("active chain table has a gap"));
            }
            out.push(v.value().try_into().map_err(|_| corrupt("active hash length"))?);
        }
        Ok((out, base))
    }

    fn read_stats(&self) -> Result<FileStats, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        match t.get(FILE_STATS_KEY).map_err(db)? {
            Some(v) => decode_stats(v.value()),
            None => Ok((HashMap::new(), HashMap::new())),
        }
    }

    fn nonblock_count(&self) -> Result<u64, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        let v = t.get(NONBLOCK_COUNT_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map(u64::from_le_bytes).map_err(|_| corrupt("nonblock_count length"))).transpose().map(|v| v.unwrap_or(0))
    }

    fn utxo_count(&self) -> Result<u64, StoreError> {
        let r = self.db.begin_read().map_err(db)?;
        let t = r.open_table(META).map_err(db)?;
        let v = t.get(UTXO_COUNT_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map(u64::from_le_bytes).map_err(|_| corrupt("utxo_count length"))).transpose().map(|v| v.unwrap_or(0))
    }

    /// One atomic commit: UTXO diff of all events, dirty index records, best tip, prune horizon.
    fn commit(&self, events: &[ChainEvent], dirty: &[(Hash256, Vec<u8>)], best: &Hash256, cm: &CommitMeta, durable: bool) -> Result<(), StoreError> {
        let mut w = self.db.begin_write().map_err(db)?;
        if !durable {
            w.set_durability(redb::Durability::None).map_err(db)?;
        }
        {
            let mut utxo = w.open_table(UTXO).map_err(db)?;
            let mut addr = w.open_table(ADDR).map_err(db)?;
            for ev in events {
                // What leaves the set and what enters it; disconnecting is the mirror image.
                let (gone, new) = match ev {
                    ChainEvent::Connected { undo, .. } => (&undo.spent, &undo.created),
                    ChainEvent::Disconnected { undo, .. } => (&undo.created, &undo.spent),
                    _ => continue,
                };
                for (op, e) in gone {
                    utxo.remove(outpoint_key(op).as_slice()).map_err(db)?;
                    addr.remove(addr_key(&e.out.lock, op).as_slice()).map_err(db)?;
                }
                for (op, e) in new {
                    utxo.insert(outpoint_key(op).as_slice(), entry_bytes(e).as_slice()).map_err(db)?;
                    addr.insert(addr_key(&e.out.lock, op).as_slice(), entry_bytes(e).as_slice()).map_err(db)?;
                }
            }
            let mut active = w.open_table(ACTIVE).map_err(db)?;
            for ev in events {
                match ev {
                    ChainEvent::Connected { hash, height, .. } => {
                        active.insert(height.to_be_bytes().as_slice(), hash.as_slice()).map_err(db)?;
                    }
                    ChainEvent::Disconnected { height, .. } => {
                        active.remove(height.to_be_bytes().as_slice()).map_err(db)?;
                    }
                    _ => {}
                }
            }
            let mut index = w.open_table(INDEX).map_err(db)?;
            for (h, bytes) in dirty {
                index.insert(h.as_slice(), bytes.as_slice()).map_err(db)?;
            }
            let mut meta = w.open_table(META).map_err(db)?;
            meta.insert(BEST_KEY, best.as_slice()).map_err(db)?;
            meta.insert(ADDR_TIP_KEY, best.as_slice()).map_err(db)?;
            meta.insert(PRUNED_KEY, cm.pruned_below.to_le_bytes().as_slice()).map_err(db)?;
            meta.insert(UTXO_COUNT_KEY, cm.utxo_count.to_le_bytes().as_slice()).map_err(db)?;
            meta.insert(NONBLOCK_COUNT_KEY, cm.nonblock_count.to_le_bytes().as_slice()).map_err(db)?;
            meta.insert(FILE_STATS_KEY, cm.stats.as_slice()).map_err(db)?;
        }
        w.commit().map_err(db)?;
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Read-only access to the storage that does NOT go through the chain.
///
/// `PersistentChain::accept_nonblock(s)` needs `&mut`, so a server that shares
/// the chain behind one lock makes every reader wait for every write, fsync
/// included. A `ChainReader` is `Clone + Send + Sync` and only touches the storage
/// layer (small cache locks, database snapshots), so RPC and P2P threads can
/// serve requests while a batch is being validated and committed.
///
/// Consistency: `best_hash`, `hash_at` and `utxo` reflect the last committed
/// state (never a half-applied batch). `entry` and `nonblock` may also return
/// nonblocks that were accepted but are not yet part of the committed state.
#[derive(Clone)]
pub struct ChainReader {
    files: Arc<Files>,
}

impl ChainReader {
    pub fn best_hash(&self) -> Result<Option<Hash256>, StoreError> {
        self.files.committed_best()
    }

    pub fn hash_at(&self, height: u64) -> Result<Option<Hash256>, StoreError> {
        self.files.committed_hash_at(height)
    }

    pub fn entry(&self, hash: &Hash256) -> Result<Option<EntryData>, StoreError> {
        Ok(self.files.record(hash)?.map(|r| r.entry()))
    }

    /// The header of a known nonblock, served from the index record: no body is
    /// read, so answering a `getheaders` costs 84 bytes per header however big
    /// the nonblocks are.
    pub fn header(&self, hash: &Hash256) -> Result<Option<NonblockHeader>, StoreError> {
        Ok(self.files.record(hash)?.map(|r| r.header))
    }

    /// `Ok(None)` for an unknown nonblock; `Err` if its data was pruned or is corrupt.
    pub fn nonblock(&self, hash: &Hash256) -> Result<Option<Arc<Nonblock>>, StoreError> {
        if self.files.record(hash)?.is_none() {
            return Ok(None);
        }
        self.files.get_nonblock(hash).map(Some).map_err(|e| corrupt(e.to_string()))
    }

    pub fn utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, StoreError> {
        self.files.get_utxo(op).map_err(|e| corrupt(e.to_string()))
    }

    /// A consistent view: one database snapshot for several calls. Separate
    /// `ChainReader` calls each see the then-latest commit, so `best_hash`
    /// followed by `hash_at` can straddle a reorganisation; a `Snapshot` cannot.
    pub fn snapshot(&self) -> Result<Snapshot, StoreError> {
        Ok(Snapshot { txn: self.files.db.begin_read().map_err(db)?, files: self.files.clone() })
    }
}

/// Everything in it comes from a single committed state of the database.
pub struct Snapshot {
    txn: redb::ReadTransaction,
    files: Arc<Files>,
}

impl Snapshot {
    pub fn best_hash(&self) -> Result<Option<Hash256>, StoreError> {
        let t = self.txn.open_table(META).map_err(db)?;
        let v = t.get(BEST_KEY).map_err(db)?;
        v.map(|g| g.value().try_into().map_err(|_| corrupt("best tip length"))).transpose()
    }

    pub fn hash_at(&self, height: u64) -> Result<Option<Hash256>, StoreError> {
        let t = self.txn.open_table(ACTIVE).map_err(db)?;
        let v = t.get(height.to_be_bytes().as_slice()).map_err(db)?;
        v.map(|g| g.value().try_into().map_err(|_| corrupt("active hash length"))).transpose()
    }

    pub fn entry(&self, hash: &Hash256) -> Result<Option<EntryData>, StoreError> {
        let t = self.txn.open_table(INDEX).map_err(db)?;
        let v = t.get(hash.as_slice()).map_err(db)?;
        v.map(|g| IndexRecord::decode(g.value()).map(|r| r.entry()).map_err(StoreError::from)).transpose()
    }

    pub fn utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, StoreError> {
        let t = self.txn.open_table(UTXO).map_err(db)?;
        let v = t.get(outpoint_key(op).as_slice()).map_err(db)?;
        v.map(|g| entry_from(g.value())).transpose()
    }

    /// The body of a nonblock that is part of this snapshot.
    pub fn nonblock(&self, hash: &Hash256) -> Result<Option<Arc<Nonblock>>, StoreError> {
        if self.entry(hash)?.is_none() {
            return Ok(None);
        }
        self.files.get_nonblock(hash).map(Some).map_err(|e| corrupt(e.to_string()))
    }
}

/// A `Chain` whose every change is mirrored to disk.
pub struct PersistentChain {
    chain: Chain,
    /// Chain changes committed since the last `drain_changes` (for the mempool).
    changes: Vec<AppliedChange>,
    change_limit: usize,
    store: Store,
    files: Arc<Files>,
    /// Set when a database commit failed. The chain in memory has already moved on and
    /// the events of that commit are gone, so carrying on would let memory and disk
    /// drift apart (coins spent in memory coming back after a cache eviction or a
    /// restart). Every later change is refused; the node must stop and restart.
    failed: Option<String>,
}

fn validate_config(params: &Params, cfg: &StoreConfig) -> Result<(), StoreError> {
    if let Some(keep) = cfg.prune_keep {
        let min = 2 * params.coinbase_maturity;
        if keep < min {
            return Err(StoreError::Config(format!("prune_keep must be at least {min}")));
        }
    }
    if cfg.max_file_bytes < 512 {
        return Err(StoreError::Config("max_file_bytes too small".into()));
    }
    Ok(())
}

impl PersistentChain {
    /// Open (or create) the data directory with default settings.
    pub fn open(params: Params, dir: &Path, genesis: &Nonblock, now: u64) -> Result<Self, StoreError> {
        Self::open_with(params, dir, genesis, now, StoreConfig::default())
    }

    pub fn open_with(params: Params, dir: &Path, genesis: &Nonblock, now: u64, cfg: StoreConfig) -> Result<Self, StoreError> {
        validate_config(&params, &cfg)?;
        let store = Store::open(dir, cfg.db_cache_bytes)?;
        let files = Arc::new(Files::open(dir, params.magic, cfg.clone(), store.db.clone())?);
        let backing: Arc<dyn Backing> = files.clone();
        let chain = match store.best()? {
            None => {
                if !list_files(&files.files, "nonblk")?.is_empty() {
                    return Err(corrupt("chainstate is missing but nonblk files exist"));
                }
                let mut chain = Chain::with_backing(params, genesis, now, backing)?;
                chain.set_utxo_cache_bytes(cfg.utxo_cache_bytes);
                chain.set_active_window(cfg.active_window);
                let events = chain.take_events();
                let mut pc = Self { chain, changes: Vec::new(), change_limit: 10_000, store, files, failed: None };
                pc.commit(&events)?;
                return Ok(pc);
            }
            Some(best) => {
                let (active, base) = store.read_active(cfg.active_window.max(2))?;
                if active.last() != Some(&best) {
                    return Err(corrupt("active chain table does not end at the best tip"));
                }
                let (blk_max, rev_max) = store.read_stats()?;
                files.set_stats(blk_max, rev_max, store.pruned_below()?);
                files.remove_leftover_files()?;
                let mut chain = Chain::restore(params, active, base, store.utxo_count()?, store.nonblock_count()?, backing)?;
                chain.set_utxo_cache_bytes(cfg.utxo_cache_bytes);
                chain.set_active_window(cfg.active_window);
                chain
            }
        };
        if chain.hash_at(0) != Some(genesis.header.hash()) {
            return Err(StoreError::WrongGenesis);
        }
        let pc = Self { chain, changes: Vec::new(), change_limit: 10_000, store, files, failed: None };
        pc.verify_recent(cfg.verify_recent)?;
        Ok(pc)
    }

    /// Rebuild the database from the `nonblk` files alone (`--reindex`).
    ///
    /// Non-destructive: the new database and new undo files are built next to
    /// the old ones and swapped in only after the replay succeeded, so a crash
    /// or error at any point leaves the previous state intact. Refused for
    /// pruned directories, whose history is incomplete.
    pub fn reindex(params: Params, dir: &Path, genesis: &Nonblock, cfg: StoreConfig) -> Result<Self, StoreError> {
        validate_config(&params, &cfg)?;
        let files_dir = dir.join("nonblocks");
        fs::create_dir_all(&files_dir)?;
        let db_path = dir.join(DB_FILE);
        let tmp_path = dir.join(REINDEX_DB_FILE);
        let magic = params.magic;
        let old_rev = list_files(&files_dir, "nonrev")?;
        let scanned;
        {
            // Hold the lock for the whole check/scan phase.
            let probe = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("node.lock"))?;
            probe.try_lock().map_err(|_| StoreError::Locked)?;
            if db_path.exists()
                && let Ok(old) = Database::open(&db_path)
                && let Ok(r) = old.begin_read()
                && let Ok(t) = r.open_table(META)
                && let Ok(Some(v)) = t.get(PRUNED_KEY)
                && v.value().try_into().map(u64::from_le_bytes).unwrap_or(0) > 0
            {
                return Err(StoreError::Pruned);
            }
            let key: [u8; 8] = match fs::read(files_dir.join(XOR_FILE)) {
                Ok(k) => k.try_into().map_err(|_| corrupt("xor.dat must be 8 bytes"))?,
                Err(_) => [0u8; 8],
            };
            scanned = scan_nonblocks(&files_dir, magic, &key)?;
        }
        // A directory whose files do not contain our genesis belongs to another chain.
        let gen_hash = genesis.header.hash();
        if !scanned.is_empty() && !scanned.iter().any(|s| s.hash == gen_hash) {
            return Err(StoreError::WrongGenesis);
        }
        let _ = fs::remove_file(&tmp_path);

        // No pruning during the replay: deleting files while the old database
        // still points at them would not be crash-safe.
        let replay_cfg = StoreConfig { prune_keep: None, ..cfg.clone() };
        {
            let store = Store::open_named(dir, REINDEX_DB_FILE, replay_cfg.db_cache_bytes)?;
            let utxo_cache_bytes = replay_cfg.utxo_cache_bytes;
            let files = Arc::new(Files::open(dir, magic, replay_cfg, store.db.clone())?);
            {
                let mut g = files.writers();
                for s in &scanned {
                    g.preloc.entry(s.hash).or_insert(s.loc);
                }
                // New undo records go to new files; the old ones stay until the swap.
                g.rev = FileSeq { prefix: "nonrev", file_no: old_rev.last().map_or(0, |l| l + 1), size: 0 };
                g.defer_sync = true;
            }
            let backing: Arc<dyn Backing> = files.clone();
            let mut chain = Chain::with_backing(params.clone(), genesis, u64::MAX, backing)?;
            chain.set_utxo_cache_bytes(utxo_cache_bytes);
            // Everything replayed here was accepted once already; a branch that later won may
            // come in while it was still the weaker one, so the anti-DoS floor stays off.
            chain.set_anti_dos(false);
            let events = chain.take_events();
            let mut pc = Self { chain, changes: Vec::new(), change_limit: 10_000, store, files, failed: None };
            pc.commit_with(&events, false)?;

            // Replay one nonblock at a time (never the whole chain in memory);
            // retry deferred orphans until no progress.
            let mut pending: Vec<&Scanned> = scanned.iter().collect();
            loop {
                let before = pending.len();
                let mut deferred = Vec::new();
                for s in pending {
                    let bytes = read_record(&pc.files.files, "nonblk", magic, &pc.files.key, s.loc, 0)?;
                    let nb = Nonblock::decode(&bytes)?;
                    match pc.chain.accept_nonblock(&nb, u64::MAX) {
                        Err(ChainError::Orphan) => deferred.push(s),
                        // A read or database failure says nothing about the nonblock: skipping
                        // it would build (and then swap in) a database missing part of the chain.
                        Err(ChainError::Backing(e)) => return Err(corrupt(format!("reindex stopped: {e}"))),
                        Err(ChainError::Inconsistent) => return Err(corrupt("reindex stopped: stored data is inconsistent")),
                        // Anything else is a consensus verdict on that nonblock, as during sync.
                        _ => {}
                    }
                    let events = pc.chain.take_events();
                    if !events.is_empty() {
                        pc.commit_with(&events, false)?;
                    }
                }
                pending = deferred;
                if pending.is_empty() || pending.len() == before {
                    break;
                }
            }
            pc.files.writers().preloc.clear();
            pc.files.flush_sync()?;
            pc.commit_with(&[], true)?; // one durable commit persists all the batched ones
        } // store and files dropped: lock and database handle released

        fs::rename(&tmp_path, &db_path)?;
        sync_dir(dir)?;
        for no in old_rev {
            let _ = fs::remove_file(file_path(&files_dir, "nonrev", no));
        }
        Self::open_with(params, dir, genesis, genesis.header.time, cfg)
    }

    fn commit(&mut self, events: &[ChainEvent]) -> Result<(), StoreError> {
        self.commit_with(events, true)
    }

    /// Refuse to change anything after a failed commit (see `failed`).
    fn check_not_failed(&self) -> Result<(), StoreError> {
        match &self.failed {
            Some(why) => Err(StoreError::Corrupt(format!("an earlier write to the database failed ({why}); restart the node"))),
            None => Ok(()),
        }
    }

    fn commit_with(&mut self, events: &[ChainEvent], durable: bool) -> Result<(), StoreError> {
        self.check_not_failed()?;
        let result = self.commit_inner(events, durable);
        if let Err(e) = &result {
            self.failed = Some(e.to_string());
        }
        result
    }

    fn commit_inner(&mut self, events: &[ChainEvent], durable: bool) -> Result<(), StoreError> {
        #[cfg(test)]
        if tests::FAIL_COMMIT.with(|f| f.replace(false)) {
            return Err(StoreError::Db("injected commit failure".into()));
        }
        let plan = self.files.plan_prune(self.chain.height())?;
        let dirty = self.files.take_dirty();
        let cm = CommitMeta { pruned_below: self.files.pruned_below(), utxo_count: self.chain.utxo_count(), nonblock_count: self.chain.nonblock_count(), stats: self.files.encoded_stats() };
        self.store.commit(events, &dirty, &self.chain.tip_hash(), &cm, durable)?;
        if self.changes.first() != Some(&AppliedChange::Resync) {
            self.changes.extend(AppliedChange::from_events(events));
            if self.changes.len() > self.change_limit {
                // Nobody is draining the feed: keep memory bounded and tell the
                // consumer to re-check everything instead of replaying events.
                self.changes.clear();
                self.changes.push(AppliedChange::Resync);
            }
        }
        // Everything is on disk now: pending changes become clean cache.
        self.files.commit_done();
        self.chain.utxo_flushed();
        if let Some(plan) = plan {
            self.files.delete_pruned(&plan);
        }
        Ok(())
    }

    /// Re-read and verify the newest `n` active nonblocks and their undo data.
    pub fn verify_recent(&self, n: u64) -> Result<(), StoreError> {
        let tip = self.chain.height();
        let from = (tip + 1).saturating_sub(n).max(self.files.pruned_below());
        for h in from..=tip {
            if n == 0 {
                break;
            }
            let hash = self.chain.hash_at(h).ok_or_else(|| corrupt(format!("no active nonblock recorded at height {h}")))?;
            self.files.verify_on_disk(&hash, true)?;
        }
        Ok(())
    }

    /// Streaming audit of the stored chain structure, which the node trusts at
    /// open (it only spot-checks the newest links): the active-chain table
    /// must equal the in-memory list, heights must be contiguous, every link
    /// must point at its predecessor, every header must hash to its key, and
    /// the cumulative work stored in each record must equal the work
    /// recomputed from the headers. Slow on long chains.
    pub fn audit_chain(&self) -> Result<(), StoreError> {
        if self.files.committed_best()? != Some(self.chain.tip_hash()) {
            return Err(corrupt("committed best tip differs from the chain tip"));
        }
        let r = self.store.db.begin_read().map_err(db)?;
        let table = r.open_table(ACTIVE).map_err(db)?;
        let mut rows = table.iter().map_err(db)?;
        let mut prev: Option<(Hash256, EntryData)> = None;
        for height in 0..=self.chain.height() {
            let hash = self.chain.hash_at(height).ok_or_else(|| corrupt("active list is shorter than the height"))?;
            let (k, v) = rows.next().ok_or_else(|| corrupt("active table is shorter than the chain"))?.map_err(db)?;
            let row_height = u64::from_be_bytes(k.value().try_into().map_err(|_| corrupt("active key length"))?);
            if row_height != height || v.value() != hash.as_slice() {
                return Err(corrupt(format!("active table row {height} disagrees with the chain")));
            }
            let rec = self.files.record(&hash)?.ok_or_else(|| corrupt(format!("no index record for active height {height}")))?;
            let e = rec.entry();
            if rec.header.hash() != hash || e.height != height || e.invalid {
                return Err(corrupt(format!("index record for active height {height} is wrong")));
            }
            let expected_work = match &prev {
                None => Work::of_bits(e.bits),
                Some((ph, pe)) => {
                    if e.prev != *ph {
                        return Err(corrupt(format!("active height {height} does not link to its predecessor")));
                    }
                    pe.work.saturating_add(Work::of_bits(e.bits))
                }
            };
            if e.work != expected_work {
                return Err(corrupt(format!("stored work at active height {height} is wrong")));
            }
            prev = Some((hash, e));
        }
        if rows.next().is_some() {
            return Err(corrupt("active table is longer than the chain"));
        }
        if prev.map(|(_, e)| e.work) != Some(self.chain.tip_work()) {
            return Err(corrupt("tip work differs from the stored chain work"));
        }
        Ok(())
    }

    /// Run redb's own integrity check (page checksums over the whole file) on a
    /// data directory that no node is using. `Ok(false)` means the database
    /// needed repair; treat that as a reason to `reindex`.
    pub fn check_database(dir: &Path) -> Result<bool, StoreError> {
        let probe = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("node.lock"))?;
        probe.try_lock().map_err(|_| StoreError::Locked)?;
        let mut database = Database::open(dir.join(DB_FILE)).map_err(db)?;
        database.check_integrity().map_err(db)
    }

    /// Full integrity audit of everything still on disk (slow on long chains).
    pub fn verify_all(&self) -> Result<(), StoreError> {
        self.audit_chain()?;
        let mut count = 0u64;
        self.files.for_each_record(|h, rec| {
            count += 1;
            self.files.verify_record(&h, &rec, self.chain.is_active(&h))
        })?;
        if count != self.chain.nonblock_count() {
            return Err(corrupt(format!("index holds {count} records but the chain counts {}", self.chain.nonblock_count())));
        }
        Ok(())
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The active-chain changes committed since the last call, oldest first. Feed
    /// them to `Mempool::apply_changes` so it drops confirmed transactions and
    /// takes back those of nonblocks that were rolled back.
    pub fn drain_changes(&mut self) -> Vec<AppliedChange> {
        std::mem::take(&mut self.changes)
    }

    /// How many changes the feed keeps before it collapses into a single
    /// `Resync` (default 10 000, about 400 KB).
    pub fn set_change_feed_limit(&mut self, limit: usize) {
        self.change_limit = limit;
    }

    /// A read-only handle that works while the chain is being written.
    pub fn reader(&self) -> ChainReader {
        ChainReader { files: self.files.clone() }
    }

    pub fn cache_stats(&self) -> CacheStats {
        let (utxos_cached, utxo_cache_bytes) = self.chain.utxo_cache_info();
        CacheStats { utxos_cached, utxo_cache_bytes, ..self.files.stats() }
    }

    /// Audit the UTXO set against the chain: entry count matches the stored
    /// count, every entry is plausible, and the total value never exceeds what
    /// the subsidy schedule can have created.
    pub fn audit_utxo(&self) -> Result<(), StoreError> {
        let entries = self.chain.utxo_entries()?;
        if entries.len() as u64 != self.chain.utxo_count() {
            return Err(corrupt(format!("utxo count {} != {} entries", self.chain.utxo_count(), entries.len())));
        }
        let tip = self.chain.height();
        let mut total: u128 = 0;
        for (_, e) in &entries {
            if e.height == 0 || e.height > tip {
                return Err(corrupt("utxo entry with impossible height"));
            }
            total += u128::from(e.out.value);
        }
        let created: u128 = (1..=tip).map(|h| u128::from(self.chain.params.subsidy(h))).sum();
        if total > created {
            return Err(corrupt("utxo set holds more value than was ever issued"));
        }
        Ok(())
    }

    /// Lowest height whose nonblock and undo data are guaranteed on disk.
    pub fn available_from(&self) -> u64 {
        self.files.pruned_below()
    }

    /// See `Chain::approve`.
    pub fn approve(&mut self, hashes: impl IntoIterator<Item = Hash256>) {
        self.chain.approve(hashes);
    }

    /// See `Chain::assume_valid`.
    pub fn assume_valid(&mut self, hashes: impl IntoIterator<Item = Hash256>) {
        self.chain.assume_valid(hashes);
    }

    pub fn accept_nonblock(&mut self, nb: &Nonblock, now: u64) -> Result<Outcome, AcceptError> {
        self.check_not_failed()?;
        let result = self.chain.accept_nonblock(nb, now);
        let events = self.chain.take_events();
        // Events always mirror the in-memory state exactly, so commit them even
        // when the call failed; then report storage failures as fatal.
        if !events.is_empty() {
            self.commit(&events)?;
        }
        // I/O failures and inconsistent stored data are never "the nonblock is bad".
        match &result {
            Err(ChainError::Backing(e)) => return Err(AcceptError::Store(corrupt(e.to_string()))),
            Err(ChainError::Inconsistent) => return Err(AcceptError::Store(corrupt("stored chain data is inconsistent"))),
            _ => {}
        }
        Ok(result?)
    }

    /// Group commit for initial sync: validate and connect many nonblocks, but
    /// fsync the data files once and commit the database once at the end
    /// instead of per nonblock. Verdicts are returned per nonblock, exactly as
    /// `accept_nonblock` would have given them. If the process dies mid-batch
    /// the database still describes the state before the batch (written bytes
    /// are unreferenced, which is harmless). Keep batches to a few thousand
    /// nonblocks: pending UTXO changes are held in memory until the commit.
    pub fn accept_nonblocks(&mut self, nbs: &[Nonblock], now: u64) -> Result<Vec<Result<Outcome, ChainError>>, StoreError> {
        self.check_not_failed()?;
        self.files.set_defer_sync(true);
        let mut results = Vec::with_capacity(nbs.len());
        let mut events = Vec::new();
        let mut fatal = None;
        for nb in nbs {
            let r = self.chain.accept_nonblock(nb, now);
            events.extend(self.chain.take_events());
            match &r {
                Err(ChainError::Backing(e)) => fatal = Some(corrupt(e.to_string())),
                Err(ChainError::Inconsistent) => fatal = Some(corrupt("stored chain data is inconsistent")),
                _ => {}
            }
            if fatal.is_some() {
                break;
            }
            results.push(r);
        }
        self.files.set_defer_sync(false);
        self.files.flush_sync()?;
        if !events.is_empty() {
            self.commit(&events)?;
        }
        match fatal {
            Some(e) => Err(e),
            None => Ok(results),
        }
    }

    /// Number of database commits so far (each is one fsync'd transaction).
    pub fn commit_count(&self) -> u64 {
        self.store.commits.load(Ordering::Relaxed)
    }

    pub fn data_dir(&self) -> &Path {
        &self.store.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Makes the next database commit on this thread fail (fault injection).
        pub(super) static FAIL_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn after_a_failed_commit_the_chain_refuses_every_change() {
        let params = Params::regtest();
        let g = crate::genesis::regtest(&params);
        let dir = std::env::temp_dir().join(format!("nothings-failcommit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut pc = PersistentChain::open(params.clone(), &dir, &g, g.header.time + 1).unwrap();
        let mine = |pc: &PersistentChain, h: u64| {
            let tip = pc.chain().tip_hash();
            let txs = vec![crate::tx::Transaction::new_coinbase(h, vec![crate::tx::TxOut { value: params.subsidy(h), lock: [1; 32] }])];
            let mut nb = Nonblock {
                header: crate::nonblock::NonblockHeader {
                    version: Nonblock::VERSION,
                    prev: tip,
                    merkle_root: [0; 32],
                    time: g.header.time + h * 600,
                    bits: pc.chain().next_bits(&tip).unwrap(),
                    nonce: 0,
                },
                txs,
            };
            nb.header.merkle_root = nb.compute_merkle_root().unwrap();
            assert!(nb.mine());
            nb
        };
        let now = g.header.time + 100_000;
        let b1 = mine(&pc, 1);
        FAIL_COMMIT.with(|f| f.set(true));
        assert!(pc.accept_nonblock(&b1, now).is_err(), "the failed commit is reported");
        // The chain in memory moved on, the disk did not: nothing more may happen.
        let b2 = mine(&pc, 2);
        assert!(pc.accept_nonblock(&b2, now).is_err());
        assert!(pc.accept_nonblocks(&[b2], now).is_err());
        drop(pc);
        // After a restart the node starts from what is on disk and goes on.
        let mut pc = PersistentChain::open(params.clone(), &dir, &g, now).unwrap();
        assert_eq!(pc.chain().height(), 0);
        let b1 = mine(&pc, 1);
        pc.accept_nonblock(&b1, now).unwrap();
        assert_eq!(pc.chain().height(), 1);
        drop(pc);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xor_is_position_aware_and_reversible() {
        let key = [1, 2, 3, 4, 5, 6, 7, 8];
        let plain = b"hello world, nonblock bytes".to_vec();
        let mut buf = plain.clone();
        xor_in_place(&mut buf, &key, 5);
        assert_ne!(buf, plain);
        xor_in_place(&mut buf, &key, 5);
        assert_eq!(buf, plain);
        // Reading a slice at its own offset equals slicing the whole-file result.
        let mut whole = plain.clone();
        xor_in_place(&mut whole, &key, 0);
        let mut part = plain[3..9].to_vec();
        xor_in_place(&mut part, &key, 3);
        assert_eq!(part, whole[3..9]);
    }
}
