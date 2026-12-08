mod common;
use common::{key, lock, sig_mut};
use nothings_chain::chain::{ChainError, Outcome};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::storage::{PersistentChain, StoreConfig, StoreError};
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn genesis_block(msg: &[u8]) -> Nonblock {
    let mut g = genesis::build(&Params::regtest(), T0, msg, 0);
    assert!(g.mine());
    g
}

fn open(dir: &Path) -> PersistentChain {
    PersistentChain::open(Params::regtest(), dir, &genesis_block(b"storage tests"), NOW).unwrap()
}

fn mk(pc: &PersistentChain, parent: Hash256, height: u64, salt: u64, txs: Vec<Transaction>, extra: u64) -> Nonblock {
    let p = &pc.chain().params;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + extra, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b = Nonblock {
        header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: pc.chain().next_bits(&parent).unwrap(), nonce: 0 },
        txs: all,
    };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

fn grow(pc: &mut PersistentChain, n: u64, salt: u64) -> Vec<Nonblock> {
    let mut out = Vec::new();
    for _ in 0..n {
        let c = pc.chain();
        let b = mk(pc, c.tip_hash(), c.height() + 1, salt, vec![], 0);
        pc.accept_nonblock(&b, NOW).unwrap();
        out.push(b);
    }
    out
}

fn spend_cb(pc: &PersistentChain, cb: &Nonblock, pay: u64) -> Transaction {
    let k = key(1);
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txs[0].txid(), vout: 0 }, k.public())],
        outputs: vec![TxOut { value: pay, lock: lock(&key(2)) }],
        memo: b"persisted memo".to_vec(),
        lock_time: 0,
    };
    tx.sign_input(0, &k, pc.chain().params.chain_id, &[cb.txs[0].outputs[0].value]);
    tx
}

#[derive(PartialEq, Debug)]
struct Snapshot {
    tip: Hash256,
    height: u64,
    work: String,
    utxos: Vec<(OutPoint, u64, u64, bool)>,
}
fn snap(pc: &PersistentChain) -> Snapshot {
    let c = pc.chain();
    let mut utxos: Vec<_> = c.utxo_entries().unwrap().iter().map(|(k, v)| (*k, v.out.value, v.height, v.coinbase)).collect();
    utxos.sort_by_key(|(k, ..)| (k.txid, k.vout));
    Snapshot { tip: c.tip_hash(), height: c.height(), work: c.tip_work().to_string(), utxos }
}

#[test]
fn reopen_restores_exact_state_and_keeps_working() {
    let dir = tempfile::tempdir().unwrap();
    let before = {
        let mut pc = open(dir.path());
        let chain = grow(&mut pc, 5, 0);
        let tx = spend_cb(&pc, &chain[0], 1_000);
        let fee = pc.chain().params.initial_reward - 1_000;
        let b = mk(&pc, pc.chain().tip_hash(), 6, 0, vec![tx], fee);
        assert_eq!(pc.accept_nonblock(&b, NOW).unwrap(), Outcome::Extended);
        grow(&mut pc, 2, 0);
        snap(&pc)
    };
    let mut pc = open(dir.path());
    assert_eq!(snap(&pc), before);
    grow(&mut pc, 3, 0); // keeps working after restart
    assert_eq!(pc.chain().height(), before.height + 3);
}

/// The address index must say exactly what a walk over the whole UTXO set says.
fn check_address_index(pc: &PersistentChain) {
    let c = pc.chain();
    let all = c.utxo_entries().unwrap();
    for n in [1u8, 2, 3] {
        let l = lock(&key(n));
        let mut walked: Vec<_> = all.iter().filter(|(_, e)| e.out.lock == l).cloned().collect();
        walked.sort_by_key(|(op, _)| (op.txid, op.vout));
        assert_eq!(c.utxos_for(&[l]).unwrap(), walked, "index of key {n} at height {}", c.height());
    }
    assert_eq!(c.utxos_for(&[lock(&key(1)), lock(&key(2))]).unwrap().len(), all.len());
}

#[test]
fn address_index_follows_spends_reorgs_restarts_and_old_databases() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        let fork = pc.chain().tip_hash();
        let a = grow(&mut pc, 6, 0);
        let tx = spend_cb(&pc, &a[0], 1_000);
        let fee = pc.chain().params.initial_reward - 1_000;
        let b = mk(&pc, pc.chain().tip_hash(), 7, 0, vec![tx], fee);
        pc.accept_nonblock(&b, NOW).unwrap();
        check_address_index(&pc);
        assert_eq!(pc.chain().utxos_for(&[lock(&key(2))]).unwrap().len(), 1);

        // A heavier branch without the spend: key 2 loses its output again.
        let mut parent = fork;
        for h in 1..=8 {
            let b = mk(&pc, parent, h, 9, vec![], 0);
            pc.accept_nonblock(&b, NOW).unwrap();
            parent = b.header.hash();
        }
        assert_eq!(pc.chain().tip_hash(), parent);
        assert!(pc.chain().utxos_for(&[lock(&key(2))]).unwrap().is_empty());
        check_address_index(&pc);
    }
    check_address_index(&open(dir.path()));

    // A database written before the index existed: no table, no marker.
    {
        let db = redb::Database::create(dir.path().join("chainstate.redb")).unwrap();
        let w = db.begin_write().unwrap();
        assert!(w.delete_table(redb::TableDefinition::<&[u8], &[u8]>::new("addr")).unwrap());
        w.open_table(redb::TableDefinition::<&[u8], &[u8]>::new("meta")).unwrap().remove(b"addr_tip".as_slice()).unwrap();
        w.commit().unwrap();
    }
    let mut pc = open(dir.path());
    check_address_index(&pc);
    grow(&mut pc, 2, 0);
    check_address_index(&pc);
}

#[test]
fn reorg_works_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (g, a_tip);
    {
        let mut pc = open(dir.path());
        g = pc.chain().tip_hash();
        let a = grow(&mut pc, 3, 0);
        a_tip = a[2].header.hash();
        // heavier branch B
        let mut parent = g;
        for h in 1..=4 {
            let b = mk(&pc, parent, h, 7, vec![], 0);
            pc.accept_nonblock(&b, NOW).unwrap();
            parent = b.header.hash();
        }
        assert_eq!(pc.chain().tip_hash(), parent);
    }
    let mut pc = open(dir.path());
    let b_tip = pc.chain().tip_hash();
    assert_ne!(b_tip, a_tip);
    // Grow A past B after the restart: needs undo data loaded from disk.
    let mut parent = a_tip;
    let mut last = None;
    for h in 4..=5 {
        let b = mk(&pc, parent, h, 0, vec![], 0);
        last = Some(pc.accept_nonblock(&b, NOW).unwrap());
        parent = b.header.hash();
    }
    assert_eq!(last, Some(Outcome::Reorg { disconnected: 4, connected: 5 }));
    assert_eq!(pc.chain().tip_hash(), parent);
    pc.verify_all().unwrap();
}

#[test]
fn invalid_marks_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (bad, tip);
    {
        let mut pc = open(dir.path());
        let g = pc.chain().tip_hash();
        grow(&mut pc, 3, 0);
        tip = pc.chain().tip_hash();
        let b1 = mk(&pc, g, 1, 5, vec![], 0);
        pc.accept_nonblock(&b1, NOW).unwrap();
        let b2 = mk(&pc, b1.header.hash(), 2, 5, vec![], 0);
        pc.accept_nonblock(&b2, NOW).unwrap();
        bad = mk(&pc, b2.header.hash(), 3, 5, vec![], 1); // overpaying coinbase
        pc.accept_nonblock(&bad, NOW).unwrap();
        let b4 = mk(&pc, bad.header.hash(), 4, 5, vec![], 0);
        assert!(matches!(pc.accept_nonblock(&b4, NOW), Err(nothings_chain::storage::AcceptError::Chain(ChainError::CoinbaseTooRich))));
    }
    let mut pc = open(dir.path());
    assert_eq!(pc.chain().tip_hash(), tip);
    assert!(matches!(pc.accept_nonblock(&bad, NOW), Err(nothings_chain::storage::AcceptError::Chain(ChainError::KnownInvalid))));
}

#[test]
fn torn_tail_and_unreferenced_records_are_harmless() {
    let dir = tempfile::tempdir().unwrap();
    let orphan_record;
    let before;
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 3, 0);
        before = snap(&pc);
        // A valid nonblock that was written to the data file but whose
        // database commit "never happened" (crash in between).
        let b = mk(&pc, pc.chain().tip_hash(), 4, 0, vec![], 0);
        let bytes = b.encode();
        let mut rec = Params::regtest().magic.to_vec();
        rec.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        rec.extend_from_slice(&bytes);
        orphan_record = (b, rec);
    }
    let file = dir.path().join("nonblocks/nonblk00000.dat");
    let key: [u8; 8] = fs::read(dir.path().join("nonblocks/xor.dat")).unwrap().try_into().unwrap();
    let mut tail = orphan_record.1.clone();
    tail.extend_from_slice(b"\xfa\x4e\x54\x52\x99\x00"); // torn header at the tail
    let start = fs::metadata(&file).unwrap().len();
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte ^= key[((start + i as u64) % 8) as usize]; // files are obfuscated
    }
    let mut f = OpenOptions::new().append(true).open(&file).unwrap();
    f.write_all(&tail).unwrap();
    drop(f);

    let mut pc = open(dir.path());
    assert_eq!(snap(&pc), before, "unreferenced bytes change nothing");
    assert_eq!(pc.accept_nonblock(&orphan_record.0, NOW).unwrap(), Outcome::Extended);
    drop(pc);
    assert_eq!(open(dir.path()).chain().height(), 4);
}

#[test]
fn corruption_is_detected_not_ignored() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 2, 0);
    }
    let file = dir.path().join("nonblocks/nonblk00000.dat");
    let mut bytes = fs::read(&file).unwrap();
    bytes[30] ^= 0xff; // inside the genesis header
    fs::write(&file, bytes).unwrap();
    let err = PersistentChain::open(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW).err();
    assert!(matches!(err, Some(StoreError::Corrupt(_))), "{err:?}");
}

#[test]
fn undo_corruption_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 2, 0);
    }
    let file = dir.path().join("nonblocks/nonrev00000.dat");
    let mut bytes = fs::read(&file).unwrap();
    let n = bytes.len();
    bytes[n - 40] ^= 0x01; // inside the last undo payload or its checksum
    fs::write(&file, bytes).unwrap();
    let err = PersistentChain::open(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW).err();
    assert!(matches!(err, Some(StoreError::Corrupt(_))), "{err:?}");
}

#[test]
fn reindex_rebuilds_the_same_state_from_nonblk_files() {
    let dir = tempfile::tempdir().unwrap();
    let before = {
        let mut pc = open(dir.path());
        let g = pc.chain().tip_hash();
        let a = grow(&mut pc, 6, 0);
        let tx = spend_cb(&pc, &a[0], 1_000);
        let fee = pc.chain().params.initial_reward - 1_000;
        let b = mk(&pc, pc.chain().tip_hash(), 7, 0, vec![tx], fee);
        pc.accept_nonblock(&b, NOW).unwrap();
        // a stale side branch that stays side
        let s1 = mk(&pc, g, 1, 9, vec![], 0);
        pc.accept_nonblock(&s1, NOW).unwrap();
        (snap(&pc), pc.chain().nonblock_count())
    };
    let pc = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), StoreConfig::default()).unwrap();
    assert_eq!((snap(&pc), pc.chain().nonblock_count()), before);
    pc.verify_all().unwrap();
    drop(pc);
    let pc = open(dir.path()); // and a normal open works afterwards
    assert_eq!(snap(&pc), before.0);
}

#[test]
fn files_rotate_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { max_file_bytes: 700, ..StoreConfig::default() };
    let before = {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg.clone()).unwrap();
        grow(&mut pc, 12, 0);
        snap(&pc)
    };
    let files: Vec<_> = fs::read_dir(dir.path().join("nonblocks")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(files.iter().filter(|f| f.starts_with("nonblk")).count() > 2, "{files:?}");
    assert!(files.iter().filter(|f| f.starts_with("nonrev")).count() > 2, "{files:?}");
    let pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg).unwrap();
    assert_eq!(snap(&pc), before);
}

#[test]
fn only_one_process_per_datadir() {
    let dir = tempfile::tempdir().unwrap();
    let _first = open(dir.path());
    let second = PersistentChain::open(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW).err();
    assert!(matches!(second, Some(StoreError::Locked)), "{second:?}");
}

#[test]
fn refuses_a_datadir_from_another_chain() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path()));
    let other = genesis_block(b"a different chain");
    let err = PersistentChain::open(Params::regtest(), dir.path(), &other, NOW).err();
    assert!(matches!(err, Some(StoreError::WrongGenesis)), "{err:?}");
}

// ───────────── long-chain features: lazy loading, cache, XOR, pruning ─────────────

fn cfg_default() -> StoreConfig {
    StoreConfig::default()
}

#[test]
fn open_reads_no_bodies_and_reorgs_read_only_what_they_need() {
    let dir = tempfile::tempdir().unwrap();
    let (g, a_tip);
    {
        let mut pc = open(dir.path());
        g = pc.chain().tip_hash();
        let a = grow(&mut pc, 25, 0);
        a_tip = a[24].header.hash();
    }
    let cfg = StoreConfig { verify_recent: 0, ..cfg_default() };
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg).unwrap();
    let s = pc.cache_stats();
    assert_eq!((s.nonblock_disk_reads, s.undo_disk_reads), (0, 0), "opening must not read nonblock bodies");
    assert_eq!(s.nonblocks_cached, 0);

    // Extending the tip needs only headers.
    let next = mk(&pc, a_tip, 26, 0, vec![], 0);
    pc.accept_nonblock(&next, NOW).unwrap();
    let s = pc.cache_stats();
    assert_eq!((s.nonblock_disk_reads, s.undo_disk_reads), (0, 0));

    // A 3-deep reorg (fork at height 23) disconnects heights 24, 25 and 26.
    // Block 26 was just added, so it is still cached: only 24 and 25 hit the disk.
    let fork = pc.chain().hash_at(23).unwrap();
    let mut parent = fork;
    for h in 24..=27 {
        let b = mk(&pc, parent, h, 5, vec![], 0);
        pc.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
    }
    assert_eq!(pc.chain().tip_hash(), parent);
    let s = pc.cache_stats();
    assert_eq!((s.nonblock_disk_reads, s.undo_disk_reads), (2, 2), "{s:?}");
    assert_ne!(g, parent);
}

#[test]
fn the_active_hash_list_in_memory_is_a_window_and_old_heights_come_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { active_window: 6, verify_recent: 0, ..cfg_default() };
    let genesis = genesis_block(b"storage tests");
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
    let blocks = grow(&mut pc, 40, 0);
    assert_eq!(pc.chain().height(), 40);
    assert!(pc.chain().window_base() > 20, "old hashes were dropped from memory: base {}", pc.chain().window_base());
    // Every height still answers, the old ones from the database.
    assert_eq!(pc.chain().hash_at(0), Some(genesis.header.hash()));
    for (i, b) in blocks.iter().enumerate() {
        assert_eq!(pc.chain().hash_at(i as u64 + 1), Some(b.header.hash()));
        assert!(pc.chain().is_active(&b.header.hash()));
    }
    // A reorganisation inside the window works.
    let tip_before = pc.chain().tip_hash();
    let mut parent = pc.chain().hash_at(37).unwrap();
    for h in 38..=42 {
        let b = mk(&pc, parent, h, 9, vec![], 0);
        pc.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
    }
    assert_eq!(pc.chain().tip_hash(), parent);
    assert_ne!(tip_before, parent);
    // One that would need to undo more than the window holds is refused, and nothing changes.
    let tip_now = pc.chain().tip_hash();
    let mut parent = pc.chain().hash_at(5).unwrap();
    let mut refused = false;
    for h in 6..=60 {
        let b = mk(&pc, parent, h, 3, vec![], 0);
        parent = b.header.hash();
        if pc.accept_nonblock(&b, NOW).is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused, "a fork far below the window must be refused");
    assert_eq!(pc.chain().tip_hash(), tip_now);
    drop(pc);
    // Reopening reads only the window, and everything still lines up.
    let pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg).unwrap();
    assert_eq!(pc.chain().tip_hash(), tip_now);
    assert_eq!(pc.chain().window_base(), pc.chain().height() + 1 - 6);
    assert_eq!(pc.chain().hash_at(5), Some(blocks[4].header.hash()));
    pc.audit_chain().unwrap();
    pc.audit_utxo().unwrap();
}

#[test]
fn caches_stay_within_their_byte_budget() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { nonblock_cache_bytes: 1_000, undo_cache_bytes: 600, ..cfg_default() };
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg.clone()).unwrap();
    let a = grow(&mut pc, 30, 0);
    let s = pc.cache_stats();
    assert!(s.nonblock_cache_bytes <= 1_000 && s.nonblocks_cached >= 1, "{s:?}");
    assert!(s.undo_cache_bytes <= 600, "{s:?}");
    // A reorg deeper than the cache must still work (reads from disk).
    let mut parent = a[19].header.hash(); // fork at height 20
    for h in 21..=32 {
        let b = mk(&pc, parent, h, 5, vec![], 0);
        pc.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
    }
    assert_eq!(pc.chain().tip_hash(), parent);
    assert!(pc.cache_stats().nonblock_disk_reads > 0);
    pc.verify_all().unwrap();
}

#[test]
fn data_files_are_xor_obfuscated_and_reopen_fine() {
    let dir = tempfile::tempdir().unwrap();
    let g = genesis_block(b"storage tests");
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 3, 0);
    }
    let key = fs::read(dir.path().join("nonblocks/xor.dat")).unwrap();
    assert_eq!(key.len(), 8);
    assert_ne!(key, vec![0u8; 8]);
    let raw = fs::read(dir.path().join("nonblocks/nonblk00000.dat")).unwrap();
    assert_ne!(&raw[..4], &Params::regtest().magic, "magic must not appear in the clear");
    let plain = g.encode();
    assert!(!raw.windows(plain.len()).any(|w| w == plain.as_slice()), "genesis bytes must not appear in the clear");
    assert_eq!(open(dir.path()).chain().height(), 3);
}

#[test]
fn unobfuscated_directories_keep_working() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { obfuscate: false, ..cfg_default() };
    {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg).unwrap();
        grow(&mut pc, 3, 0);
    }
    assert!(!dir.path().join("nonblocks/xor.dat").exists());
    let raw = fs::read(dir.path().join("nonblocks/nonblk00000.dat")).unwrap();
    assert_eq!(&raw[..4], &Params::regtest().magic);
    // Reopening with the default (obfuscating) config must not switch keys.
    let pc = open(dir.path());
    assert_eq!(pc.chain().height(), 3);
    assert!(!dir.path().join("nonblocks/xor.dat").exists());
}

#[test]
fn pruning_deletes_old_files_and_refuses_too_deep_reorgs() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { max_file_bytes: 700, prune_keep: Some(12), ..cfg_default() };
    let genesis = genesis_block(b"storage tests");
    let (tip, a20);
    {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
        let a = grow(&mut pc, 60, 0);
        a20 = a[19].header.hash(); // block at height 20
        tip = pc.chain().tip_hash();
        assert!(!dir.path().join("nonblocks/nonblk00000.dat").exists(), "oldest file must be pruned");
        assert!(!dir.path().join("nonblocks/nonrev00000.dat").exists());
        assert!(pc.available_from() > 20, "{}", pc.available_from());

        // A competing branch rooted at height 20 becomes heavier, but would
        // need undo data that was pruned: refused, chain untouched.
        let mut parent = a20;
        let mut last = None;
        for h in 21..=62 {
            let b = mk(&pc, parent, h, 5, vec![], 0);
            last = Some(pc.accept_nonblock(&b, NOW));
            parent = b.header.hash();
            if matches!(last, Some(Err(_))) {
                break;
            }
        }
        assert!(matches!(last, Some(Err(nothings_chain::storage::AcceptError::Chain(ChainError::TooDeep)))), "{last:?}");
        assert_eq!(pc.chain().tip_hash(), tip);
        pc.verify_all().unwrap(); // everything that remains is intact
    }
    // A crash between a pruning commit and the deletion of the files leaves them on
    // disk: they are removed at the next start.
    for name in ["nonblk00000.dat", "nonrev00000.dat"] {
        std::fs::write(dir.path().join("nonblocks").join(name), b"left over").unwrap();
    }
    // The prune horizon and state survive a restart; shallow reorgs still work.
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
    assert!(!dir.path().join("nonblocks/nonblk00000.dat").exists(), "left-over pruned file removed");
    assert!(!dir.path().join("nonblocks/nonrev00000.dat").exists());
    assert_eq!(pc.chain().tip_hash(), tip);
    assert!(pc.available_from() > 20);
    let h = pc.chain().height();
    let fork = pc.chain().hash_at(h - 2).unwrap();
    let mut parent = fork;
    let mut outcome = None;
    for hh in h - 1..=h + 1 {
        let b = mk(&pc, parent, hh, 9, vec![], 0);
        outcome = Some(pc.accept_nonblock(&b, NOW).unwrap());
        parent = b.header.hash();
    }
    assert_eq!(outcome, Some(Outcome::Reorg { disconnected: 2, connected: 3 }));
    drop(pc);
    // Reindex needs the full history: refused for pruned directories.
    let err = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis, cfg).err();
    assert!(matches!(err, Some(StoreError::Pruned)), "{err:?}");
}

#[test]
fn bad_storage_config_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let too_small = StoreConfig { prune_keep: Some(3), ..cfg_default() };
    let err = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, too_small).err();
    assert!(matches!(err, Some(StoreError::Config(_))), "{err:?}");
}

#[test]
fn verify_all_catches_corruption_in_an_old_nonblock() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 6, 0);
    }
    // Corrupt the very first record (genesis) AFTER verify_recent's window.
    let file = dir.path().join("nonblocks/nonblk00000.dat");
    let mut bytes = fs::read(&file).unwrap();
    bytes[20] ^= 0x40;
    fs::write(&file, bytes).unwrap();
    let cfg = StoreConfig { verify_recent: 2, ..cfg_default() };
    let pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg).unwrap();
    assert!(matches!(pc.verify_all(), Err(StoreError::Corrupt(_))));
}

// ───────────── findings from review: torn tails, reindex safety, I/O vs consensus ─────────────

fn obfuscated_append(dir: &Path, file: &str, bytes: &[u8]) {
    let path = dir.join("nonblocks").join(file);
    let key: [u8; 8] = fs::read(dir.join("nonblocks/xor.dat")).unwrap().try_into().unwrap();
    let start = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let mut buf = bytes.to_vec();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= key[((start + i as u64) % 8) as usize];
    }
    OpenOptions::new().create(true).append(true).open(path).unwrap().write_all(&buf).unwrap();
}

fn record_bytes(nb: &Nonblock) -> Vec<u8> {
    let bytes = nb.encode();
    let mut rec = Params::regtest().magic.to_vec();
    rec.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    rec.extend_from_slice(&bytes);
    rec
}

#[test]
fn torn_tail_then_more_blocks_then_reindex_keeps_the_whole_chain() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 3, 0);
    }
    obfuscated_append(dir.path(), "nonblk00000.dat", &[0xAB; 37]); // crash leaves a torn write
    let before = {
        let mut pc = open(dir.path());
        grow(&mut pc, 3, 0); // must NOT be appended behind the garbage
        snap(&pc)
    };
    assert_eq!(before.height, 6);
    let files: Vec<_> = fs::read_dir(dir.path().join("nonblocks")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(files.contains(&"nonblk00001.dat".to_string()), "{files:?}");

    let pc = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), cfg_default()).unwrap();
    assert_eq!(snap(&pc), before, "reindex must not truncate the chain");
}

#[test]
fn scanner_resynchronises_after_garbage_in_the_middle_of_a_file() {
    // Legacy layout: good records written AFTER garbage in the same file.
    let dir = tempfile::tempdir().unwrap();
    let blocks = {
        let mut pc = open(dir.path());
        grow(&mut pc, 5, 0)
    };
    let mut plain = record_bytes(&genesis_block(b"storage tests"));
    for b in &blocks[..3] {
        plain.extend(record_bytes(b));
    }
    plain.extend([0xCD; 21]); // torn write
    for b in &blocks[3..] {
        plain.extend(record_bytes(b)); // good data behind the garbage
    }
    let file = dir.path().join("nonblocks/nonblk00000.dat");
    fs::write(&file, b"").unwrap();
    obfuscated_append(dir.path(), "nonblk00000.dat", &plain);

    let pc = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), cfg_default()).unwrap();
    assert_eq!(pc.chain().height(), 5);
    assert_eq!(pc.chain().tip_hash(), blocks[4].header.hash());
}

#[test]
fn failed_reindex_leaves_the_old_state_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let before = {
        let mut pc = open(dir.path());
        grow(&mut pc, 5, 0);
        snap(&pc)
    };
    // Wrong genesis: refused before anything is deleted or replaced.
    let err = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis_block(b"another chain"), cfg_default()).err();
    assert!(matches!(err, Some(StoreError::WrongGenesis)), "{err:?}");
    assert!(!dir.path().join("chainstate.reindex.redb").exists(), "no temp db left behind");
    assert_eq!(snap(&open(dir.path())), before);
    // A successful reindex leaves no temporary files behind.
    drop(PersistentChain::reindex(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), cfg_default()).unwrap());
    assert!(!dir.path().join("chainstate.reindex.redb").exists());
    assert_eq!(snap(&open(dir.path())), before);
}

#[test]
fn corrupt_side_branch_body_fails_the_reorg_without_condemning_anyone() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { obfuscate: false, verify_recent: 0, ..cfg_default() };
    let genesis = genesis_block(b"storage tests");
    let (b2, a_tip, side);
    {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
        let g = pc.chain().tip_hash();
        a_tip = grow(&mut pc, 5, 0)[4].header.hash();
        let mut parent = g;
        let mut blocks = Vec::new();
        for h in 1..=3 {
            let b = mk(&pc, parent, h, 5, vec![], 0);
            assert_eq!(pc.accept_nonblock(&b, NOW).unwrap(), Outcome::SideBranch);
            parent = b.header.hash();
            blocks.push(b);
        }
        b2 = blocks[1].clone();
        side = parent;
    }
    // Flip a byte inside the stored side-branch block #2.
    let file = dir.path().join("nonblocks/nonblk00000.dat");
    let mut bytes = fs::read(&file).unwrap();
    let enc = b2.encode();
    let pos = bytes.windows(enc.len()).position(|w| w == enc.as_slice()).expect("block present");
    bytes[pos + enc.len() - 8] ^= 0xff;
    fs::write(&file, bytes).unwrap();

    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
    let mut parent = side;
    let mut last = None;
    for h in 4..=6 {
        let b = mk(&pc, parent, h, 5, vec![], 0);
        last = Some(pc.accept_nonblock(&b, NOW));
        parent = b.header.hash();
    }
    assert!(matches!(last, Some(Err(nothings_chain::storage::AcceptError::Store(StoreError::Corrupt(_))))), "{last:?}");
    assert_eq!(pc.chain().tip_hash(), a_tip, "active chain unchanged");
    assert!(!pc.chain().is_invalid(&b2.header.hash()), "an I/O problem is not a consensus verdict");
    assert!(!pc.chain().is_invalid(&parent));
}

/// Manual smoke test for long chains (not run by default):
/// `LEN=20000 cargo test --release --test storage smoke_long_chain -- --ignored --nocapture`
#[test]
#[ignore]
fn smoke_long_chain() {
    use std::time::Instant;
    let len: u64 = std::env::var("LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let now = T0 + (len + 10) * 600;
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let cfg = StoreConfig { nonblock_cache_bytes: 8 << 20, undo_cache_bytes: 4 << 20, max_file_bytes: 4 << 20, ..cfg_default() };

    // Generate with an in-memory chain; feed the disk chain in group commits.
    let t = Instant::now();
    let mut gen_chain = Chain::new(Params::regtest(), &genesis, now).unwrap();
    let mut stream = Vec::with_capacity(len as usize);
    for _ in 0..len {
        let b = mk_on(&gen_chain, gen_chain.tip_hash(), gen_chain.height() + 1, 0, vec![], 0);
        gen_chain.accept_nonblock(&b, now).unwrap();
        stream.push(b);
    }
    drop(gen_chain);
    eprintln!("generated {len} nonblocks in {:?}", t.elapsed());
    let t = Instant::now();
    {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, now, cfg.clone()).unwrap();
        for batch in stream.chunks(500) {
            for r in pc.accept_nonblocks(batch, now).unwrap() {
                r.unwrap();
            }
        }
        eprintln!("stored {len} nonblocks in {:?} with {} commits; caches {:?}", t.elapsed(), pc.commit_count(), pc.cache_stats());
    }
    let size: u64 = fs::read_dir(dir.path().join("nonblocks")).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum();
    eprintln!("nonblocks dir: {} KiB, chainstate.redb: {} KiB", size / 1024, fs::metadata(dir.path().join("chainstate.redb")).unwrap().len() / 1024);

    let t = Instant::now();
    let pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, now, cfg.clone()).unwrap();
    eprintln!("reopen (verify_recent=288): {:?}; reads {:?}", t.elapsed(), pc.cache_stats());
    assert_eq!(pc.chain().height(), len);
    let t = Instant::now();
    pc.verify_all().unwrap();
    eprintln!("verify_all: {:?}", t.elapsed());
    drop(pc);

    let t = Instant::now();
    let pc = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis, cfg).unwrap();
    eprintln!("reindex: {:?}", t.elapsed());
    assert_eq!(pc.chain().height(), len);
}

// ───────────── UTXO set on disk ─────────────

#[test]
fn utxo_set_is_not_loaded_at_open_and_spends_read_through_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let (blocks, count) = {
        let mut pc = open(dir.path());
        let blocks = grow(&mut pc, 12, 0);
        (blocks, pc.chain().utxo_count())
    };
    assert_eq!(count, 12);
    let cfg = StoreConfig { verify_recent: 0, ..cfg_default() };
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg).unwrap();
    let s = pc.cache_stats();
    assert_eq!((s.utxos_cached, s.utxo_disk_reads), (0, 0), "opening must not read the UTXO set");
    assert_eq!(pc.chain().utxo_count(), 12);

    // Spend block 1's coinbase: the input is looked up on disk, exactly once.
    let tx = spend_cb(&pc, &blocks[0], 1_000);
    let fee = pc.chain().params.initial_reward - 1_000;
    let b = mk(&pc, pc.chain().tip_hash(), 13, 0, vec![tx], fee);
    assert_eq!(pc.accept_nonblock(&b, NOW).unwrap(), Outcome::Extended);
    let s = pc.cache_stats();
    assert_eq!(s.utxo_disk_reads, 1, "{s:?}");
    assert_eq!(pc.chain().utxo_count(), 13); // +1 coinbase +1 payment -1 spent
    pc.audit_utxo().unwrap();

    // Outputs created by the block just committed are served from the cache.
    let before = pc.cache_stats().utxo_disk_reads;
    let op = OutPoint { txid: b.txs[0].txid(), vout: 0 };
    assert!(pc.chain().utxo(&op).is_some());
    assert_eq!(pc.cache_stats().utxo_disk_reads, before);
}

#[test]
fn utxo_cache_respects_its_budget_and_the_set_stays_correct() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { utxo_cache_bytes: 128 * 4, ..cfg_default() };
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis_block(b"storage tests"), NOW, cfg).unwrap();
    let blocks = grow(&mut pc, 40, 0);
    let s = pc.cache_stats();
    assert!(s.utxos_cached <= 4 && s.utxo_cache_bytes <= 128 * 4, "{s:?}");
    assert_eq!(pc.chain().utxo_count(), 40);
    // Spend old outputs that are certainly no longer cached.
    for (i, b) in blocks.iter().take(3).enumerate() {
        let tx = spend_cb(&pc, b, 1_000 + i as u64);
        let fee = pc.chain().params.initial_reward - 1_000 - i as u64;
        let c = pc.chain();
        let nb = mk(&pc, c.tip_hash(), c.height() + 1, 0, vec![tx], fee);
        pc.accept_nonblock(&nb, NOW).unwrap();
    }
    assert!(pc.cache_stats().utxo_disk_reads >= 3);
    pc.audit_utxo().unwrap();
}

#[test]
fn memory_chain_and_disk_chain_agree_through_spends_and_reorgs() {
    use nothings_chain::chain::Chain;
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let cfg = StoreConfig { utxo_cache_bytes: 128 * 2, ..cfg_default() };
    let mut disk = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg).unwrap();
    let mut mem = Chain::new(Params::regtest(), &genesis, NOW).unwrap();
    let mut feed = |disk: &mut PersistentChain, b: &Nonblock| {
        let a = disk.accept_nonblock(b, NOW).map_err(|e| e.to_string());
        let m = mem.accept_nonblock(b, NOW).map_err(|e| e.to_string());
        assert_eq!(a, m, "both chains must give the same verdict");
    };

    let g = disk.chain().tip_hash();
    let a = {
        let mut v = Vec::new();
        let mut parent = g;
        for h in 1..=8u64 {
            let txs = if h == 7 { vec![spend_cb(&disk, &v[0], 1_000)] } else { vec![] };
            let extra = if h == 7 { disk.chain().params.initial_reward - 1_000 } else { 0 };
            let b = mk(&disk, parent, h, 0, txs, extra);
            feed(&mut disk, &b);
            parent = b.header.hash();
            v.push(b);
        }
        v
    };
    // A heavier branch from height 5 that does not contain the spend.
    let mut parent = a[4].header.hash();
    for h in 6..=10u64 {
        let b = mk(&disk, parent, h, 3, vec![], 0);
        feed(&mut disk, &b);
        parent = b.header.hash();
    }
    assert_eq!(disk.chain().tip_hash(), mem.tip_hash());
    let norm = |c: &Chain| {
        let mut v: Vec<_> = c.utxo_entries().unwrap().into_iter().map(|(k, e)| (k.txid, k.vout, e.out.value, e.height, e.coinbase)).collect();
        v.sort();
        v
    };
    assert_eq!(norm(disk.chain()), norm(&mem));
    assert_eq!(disk.chain().utxo_count(), mem.utxo_count());
    disk.audit_utxo().unwrap();
}

#[test]
fn utxo_state_survives_restart_reorg_and_reindex() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let before = {
        let mut pc = open(dir.path());
        let a = grow(&mut pc, 8, 0);
        let tx = spend_cb(&pc, &a[0], 1_000);
        let fee = pc.chain().params.initial_reward - 1_000;
        let b = mk(&pc, pc.chain().tip_hash(), 9, 0, vec![tx], fee);
        pc.accept_nonblock(&b, NOW).unwrap();
        snap(&pc)
    };
    let pc = open(dir.path());
    assert_eq!(snap(&pc), before);
    pc.audit_utxo().unwrap();
    drop(pc);
    let pc = PersistentChain::reindex(Params::regtest(), dir.path(), &genesis, cfg_default()).unwrap();
    assert_eq!(snap(&pc), before);
    pc.audit_utxo().unwrap();
}

#[test]
fn concurrent_readers_with_cold_caches_do_not_block_or_misread() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let cfg = StoreConfig { nonblock_cache_bytes: 600, undo_cache_bytes: 300, utxo_cache_bytes: 256, verify_recent: 0, ..cfg_default() };
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg).unwrap();
    let blocks = grow(&mut pc, 40, 0);
    let hashes: Vec<Hash256> = blocks.iter().map(|b| b.header.hash()).collect();
    let coinbases: Vec<OutPoint> = blocks.iter().map(|b| OutPoint { txid: b.txs[0].txid(), vout: 0 }).collect();
    let pc = &pc;
    std::thread::scope(|scope| {
        for t in 0..6usize {
            let (hashes, coinbases) = (&hashes, &coinbases);
            scope.spawn(move || {
                for i in 0..300usize {
                    let k = (i * 7 + t * 13) % hashes.len();
                    let nb = pc.chain().nonblock(&hashes[k]).expect("readable");
                    assert_eq!(nb.header.hash(), hashes[k]);
                    assert!(pc.chain().utxo(&coinbases[k]).is_some());
                }
            });
        }
        scope.spawn(|| pc.verify_all().unwrap()); // a slow audit running alongside
    });
    assert!(pc.cache_stats().nonblock_disk_reads > 0, "caches were too small to hide the I/O");
}

// ───────────── prefetch, parallel signatures, group commit, memory ─────────────

use nothings_chain::chain::Chain;

/// Like `mk`, but takes any `Chain` (to generate blocks for a batch).
fn mk_on(c: &Chain, parent: Hash256, height: u64, salt: u64, txs: Vec<Transaction>, extra: u64) -> Nonblock {
    let p = &c.params;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + extra, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

/// Regtest with a long halving interval so early coinbases all pay the same.
fn flat_params() -> Params {
    Params { halving_interval: 1_000, ..Params::regtest() }
}

fn spend_with(params: &Params, cb: &Nonblock, pay: u64) -> Transaction {
    let k = key(1);
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txs[0].txid(), vout: 0 }, k.public())],
        outputs: vec![TxOut { value: pay, lock: lock(&key(2)) }],
        memo: vec![],
        lock_time: 0,
    };
    tx.sign_input(0, &k, params.chain_id, &[cb.txs[0].outputs[0].value]);
    tx
}

#[test]
fn a_nonblock_with_many_inputs_costs_one_batched_database_read() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let params = flat_params();
    let blocks = {
        let mut pc = PersistentChain::open_with(params.clone(), dir.path(), &genesis, NOW, cfg_default()).unwrap();
        grow(&mut pc, 20, 0)
    };
    // Cold start: nothing cached, then one nonblock spending 12 old coinbases.
    let cfg = StoreConfig { verify_recent: 0, ..cfg_default() };
    let mut pc = PersistentChain::open_with(params.clone(), dir.path(), &genesis, NOW, cfg).unwrap();
    assert_eq!(pc.cache_stats().utxo_disk_reads, 0);
    let pay = 1_000u64;
    let txs: Vec<_> = blocks[..12].iter().map(|b| spend_with(&params, b, pay)).collect();
    let fee = 12 * (params.subsidy(1) - pay);
    let b = mk(&pc, pc.chain().tip_hash(), 21, 0, txs, fee);
    assert_eq!(pc.accept_nonblock(&b, NOW).unwrap(), Outcome::Extended);
    assert_eq!(pc.cache_stats().utxo_disk_reads, 1, "12 inputs must be fetched in a single read");
    assert_eq!(pc.chain().utxo_count(), 20 + 1 + 12 - 12);
    pc.audit_utxo().unwrap();
}

#[test]
fn many_signatures_are_verified_in_parallel_with_the_same_verdicts() {
    let params = flat_params();
    let genesis = genesis_block(b"storage tests");
    let mut mem = Chain::new(params.clone(), &genesis, NOW).unwrap();
    let mut blocks = Vec::new();
    for h in 1..=60u64 {
        let b = mk_on(&mem, mem.tip_hash(), h, 0, vec![], 0);
        mem.accept_nonblock(&b, NOW).unwrap();
        blocks.push(b);
    }
    // 50 independent signatures: well above the parallel threshold.
    let pay = 1_000u64;
    let txs: Vec<_> = blocks[..50].iter().map(|b| spend_with(&params, b, pay)).collect();
    let fee = 50 * (params.subsidy(1) - pay);

    // One forged signature somewhere in the middle must reject the whole nonblock.
    let mut forged = txs.clone();
    sig_mut(&mut forged[37], 0)[10] ^= 0x01;
    let bad = mk_on(&mem, mem.tip_hash(), 61, 0, forged, fee);
    let tip = mem.tip_hash();
    assert_eq!(mem.accept_nonblock(&bad, NOW), Err(ChainError::BadSignature));
    assert_eq!(mem.tip_hash(), tip, "a rejected nonblock changes nothing");

    let good = mk_on(&mem, mem.tip_hash(), 61, 0, txs, fee);
    assert_eq!(mem.accept_nonblock(&good, NOW), Ok(Outcome::Extended));
    assert_eq!(mem.utxo_count(), 60 + 1 + 50 - 50);
}

#[test]
fn group_commit_matches_one_by_one_with_a_single_commit() {
    let genesis = genesis_block(b"storage tests");
    let params = Params::regtest();
    // Generate a chain with a competing branch and one orphan, using a memory chain.
    let mut gen_chain = Chain::new(params.clone(), &genesis, NOW).unwrap();
    let mut stream: Vec<Nonblock> = Vec::new();
    let g = gen_chain.tip_hash();
    for h in 1..=12u64 {
        let b = mk_on(&gen_chain, gen_chain.tip_hash(), h, 0, vec![], 0);
        gen_chain.accept_nonblock(&b, NOW).unwrap();
        stream.push(b);
    }
    let mut parent = g; // a heavier branch from genesis: 13 blocks
    for h in 1..=13u64 {
        let b = mk_on(&gen_chain, parent, h, 7, vec![], 0);
        gen_chain.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
        stream.push(b);
    }
    let mut orphan = stream[3].clone();
    orphan.header.prev = [9; 32];
    assert!(orphan.mine());
    stream.insert(5, orphan);

    // One by one.
    let dir1 = tempfile::tempdir().unwrap();
    let mut one = PersistentChain::open_with(params.clone(), dir1.path(), &genesis, NOW, cfg_default()).unwrap();
    let verdicts_one: Vec<_> = stream.iter().map(|b| one.accept_nonblock(b, NOW).map_err(|e| e.to_string())).collect();

    // Batched.
    let dir2 = tempfile::tempdir().unwrap();
    let mut batch = PersistentChain::open_with(params.clone(), dir2.path(), &genesis, NOW, cfg_default()).unwrap();
    let before = batch.commit_count();
    let verdicts_batch: Vec<_> = batch.accept_nonblocks(&stream, NOW).unwrap().into_iter().map(|r| r.map_err(|e| e.to_string())).collect();
    assert_eq!(batch.commit_count() - before, 1, "the whole batch is one commit");
    assert!(one.commit_count() > 20);

    assert_eq!(verdicts_batch, verdicts_one);
    assert_eq!(snap(&batch), snap(&one));
    assert!(verdicts_batch.iter().any(|v| v.is_err()), "the orphan was rejected");
    batch.audit_utxo().unwrap();
    batch.verify_all().unwrap();
    drop(batch);
    assert_eq!(snap(&open(dir2.path())), snap(&one), "and it reopens to the same state");
}

#[test]
fn the_tree_lives_in_the_database_not_in_memory() {
    // The only O(chain) structure left in RAM is the active-chain hash list.
    assert_eq!(Chain::resident_bytes_per_nonblock(), 32, "per nonblock inside the window; the window itself is bounded");
}

#[test]
fn a_crash_before_the_batch_commit_leaves_the_previous_state_and_replays_cleanly() {
    let genesis = genesis_block(b"storage tests");
    let params = Params::regtest();
    // The stream to feed: a main chain, then a heavier branch (a reorg inside the batch).
    let mut gen_chain = Chain::new(params.clone(), &genesis, NOW).unwrap();
    let mut stream: Vec<Nonblock> = Vec::new();
    let g = gen_chain.tip_hash();
    for h in 1..=10u64 {
        let b = mk_on(&gen_chain, gen_chain.tip_hash(), h, 0, vec![], 0);
        gen_chain.accept_nonblock(&b, NOW).unwrap();
        stream.push(b);
    }
    let mut parent = g;
    for h in 1..=11u64 {
        let b = mk_on(&gen_chain, parent, h, 7, vec![], 0);
        gen_chain.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
        stream.push(b);
    }
    // Reference: the same stream accepted one by one on a clean directory.
    let ref_dir = tempfile::tempdir().unwrap();
    let reference = {
        let mut pc = PersistentChain::open_with(params.clone(), ref_dir.path(), &genesis, NOW, cfg_default()).unwrap();
        for b in &stream {
            pc.accept_nonblock(b, NOW).unwrap();
        }
        snap(&pc)
    };

    let dir = tempfile::tempdir().unwrap();
    let before = {
        let pc = PersistentChain::open_with(params.clone(), dir.path(), &genesis, NOW, cfg_default()).unwrap();
        snap(&pc)
    };
    let saved = dir.path().join("saved.redb");
    fs::copy(dir.path().join("chainstate.redb"), &saved).unwrap();

    // Run the batch, then pretend the database commit never reached the disk
    // while the data files (fsynced first) did.
    {
        let mut pc = PersistentChain::open_with(params.clone(), dir.path(), &genesis, NOW, cfg_default()).unwrap();
        for r in pc.accept_nonblocks(&stream, NOW).unwrap() {
            r.unwrap();
        }
        assert_eq!(snap(&pc), reference);
    }
    fs::copy(&saved, dir.path().join("chainstate.redb")).unwrap();

    // 1. The previous state comes back, intact.
    let mut pc = PersistentChain::open_with(params.clone(), dir.path(), &genesis, NOW, cfg_default()).unwrap();
    assert_eq!(snap(&pc), before);
    pc.verify_all().unwrap();
    pc.audit_utxo().unwrap();
    // 2. Feeding the stream again reaches exactly the reference state.
    for r in pc.accept_nonblocks(&stream, NOW).unwrap() {
        r.unwrap();
    }
    assert_eq!(snap(&pc), reference);
    pc.verify_all().unwrap();
    drop(pc);
    // 3. Duplicate records now sit in the nonblk files; reindex must dedupe them.
    let pc = PersistentChain::reindex(params, dir.path(), &genesis, cfg_default()).unwrap();
    assert_eq!(snap(&pc), reference);
    pc.audit_utxo().unwrap();
    pc.verify_all().unwrap(); // active table, work and links agree after reindex too
}

#[test]
fn restart_after_pruning_does_not_trigger_a_needless_rescan() {
    // Rows already flagged pruned must not re-add stats for deleted files.
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let cfg = StoreConfig { max_file_bytes: 700, prune_keep: Some(12), ..cfg_default() };
    {
        let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg.clone()).unwrap();
        grow(&mut pc, 60, 0);
        assert!(pc.available_from() > 0);
    }
    let first_remaining = fs::read_dir(dir.path().join("nonblocks")).unwrap().filter_map(|e| e.unwrap().file_name().into_string().ok()).filter(|n| n.starts_with("nonblk")).min().unwrap();
    assert_ne!(first_remaining, "nonblk00000.dat");
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW, cfg).unwrap();
    grow(&mut pc, 5, 0); // commits (and would prune) without error or stale stats
    pc.verify_all().unwrap();
}

// Large-scale measurement helpers (manual): build in one process, open in another.
// BUILD:  KEEP_DIR=/tmp/x LEN=1000000 cargo test --release --test storage smoke_build_only -- --ignored --nocapture
// OPEN:   KEEP_DIR=/tmp/x LEN=1000000 /usr/bin/time -l <test binary> smoke_open_only --ignored --nocapture
#[test]
#[ignore]
fn smoke_build_only() {
    use std::time::Instant;
    let len: u64 = std::env::var("LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(1_000_000);
    let dir = std::path::PathBuf::from(std::env::var("KEEP_DIR").expect("set KEEP_DIR"));
    fs::create_dir_all(&dir).unwrap();
    let now = T0 + (len + 10) * 600;
    let genesis = genesis_block(b"storage tests");
    let t = Instant::now();
    let mut gen_chain = Chain::new(Params::regtest(), &genesis, now).unwrap();
    let mut pc = PersistentChain::open(Params::regtest(), &dir, &genesis, now).unwrap();
    let mut batch = Vec::new();
    for _ in 0..len {
        let b = mk_on(&gen_chain, gen_chain.tip_hash(), gen_chain.height() + 1, 0, vec![], 0);
        gen_chain.accept_nonblock(&b, now).unwrap();
        batch.push(b);
        if batch.len() == 500 {
            for r in pc.accept_nonblocks(&batch, now).unwrap() {
                r.unwrap();
            }
            batch.clear();
        }
    }
    for r in pc.accept_nonblocks(&batch, now).unwrap() {
        r.unwrap();
    }
    eprintln!("built and stored {len} nonblocks in {:?}", t.elapsed());
}

#[test]
#[ignore]
fn smoke_open_only() {
    use std::time::Instant;
    let len: u64 = std::env::var("LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(1_000_000);
    let dir = std::path::PathBuf::from(std::env::var("KEEP_DIR").expect("set KEEP_DIR"));
    let now = T0 + (len + 10) * 600;
    let t = Instant::now();
    let cache_mb: usize = std::env::var("DB_CACHE_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let cfg = StoreConfig { db_cache_bytes: cache_mb << 20, ..StoreConfig::default() };
    let pc = PersistentChain::open_with(Params::regtest(), &dir, &genesis_block(b"storage tests"), now, cfg).unwrap();
    eprintln!("open: {:?}; height {}; utxo_count {}; {:?}", t.elapsed(), pc.chain().height(), pc.chain().utxo_count(), pc.cache_stats());
    assert_eq!(pc.chain().height(), len);
    let rss_kb = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    eprintln!("resident memory after open: {} MB ({} bytes per nonblock)", rss_kb / 1024, rss_kb * 1024 / len);
    if std::env::var("VERIFY").is_ok() {
        let t = Instant::now();
        pc.verify_all().unwrap();
        let rss_kb = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        eprintln!("verify_all (audit_chain + every record): {:?}; resident after: {} MB", t.elapsed(), rss_kb / 1024);
    }
}

#[test]
fn readers_keep_working_while_a_big_batch_is_written() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let params = Params::regtest();
    let mut gen_chain = Chain::new(params.clone(), &genesis, T0 + 5_000 * 600).unwrap();
    let mut stream = Vec::new();
    for h in 1..=3_000u64 {
        let b = mk_on(&gen_chain, gen_chain.tip_hash(), h, 0, vec![], 0);
        gen_chain.accept_nonblock(&b, T0 + 5_000 * 600).unwrap();
        stream.push(b);
    }
    let now = T0 + 5_000 * 600;
    let mut pc = PersistentChain::open_with(params, dir.path(), &genesis, now, cfg_default()).unwrap();
    let first = pc.accept_nonblocks(&stream[..10], now).unwrap();
    assert!(first.iter().all(|r| r.is_ok()));
    let reader = pc.reader();
    let known = stream[5].header.hash();

    let writing = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let reads_during_write = AtomicU64::new(0);
    let heights_seen = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut last_height = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let best = reader.best_hash().unwrap().expect("a best tip exists");
                let height = reader.entry(&best).unwrap().expect("best has an entry").height;
                assert!(height >= last_height, "the committed tip never goes backwards here");
                last_height = height;
                assert_eq!(reader.hash_at(height).unwrap(), Some(best));
                assert!(reader.nonblock(&known).unwrap().is_some());
                assert!(reader.utxo(&OutPoint { txid: stream[5].txs[0].txid(), vout: 0 }).unwrap().is_some());
                if writing.load(Ordering::Relaxed) {
                    reads_during_write.fetch_add(1, Ordering::Relaxed);
                    heights_seen.lock().unwrap().push(height);
                }
            }
        });
        writing.store(true, Ordering::Relaxed);
        for batch in stream[10..].chunks(1_000) {
            for r in pc.accept_nonblocks(batch, now).unwrap() {
                r.unwrap();
            }
        }
        writing.store(false, Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
    });
    assert!(reads_during_write.load(Ordering::Relaxed) > 20, "readers made {} reads during the write", reads_during_write.load(Ordering::Relaxed));
    let seen = heights_seen.lock().unwrap();
    assert!(seen.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(pc.chain().height(), 3_000);
    assert_eq!(reader.best_hash().unwrap(), Some(pc.chain().tip_hash()));
}

// ───────────── redundant stored structure is audited ─────────────

fn tamper<F: FnOnce(&redb::WriteTransaction)>(dir: &Path, f: F) {
    let database = redb::Database::open(dir.join("chainstate.redb")).unwrap();
    let w = database.begin_write().unwrap();
    f(&w);
    w.commit().unwrap();
}

#[test]
fn a_wrong_deep_row_in_the_active_table_is_caught_by_the_audit() {
    use redb::TableDefinition;
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let hashes: Vec<Hash256> = {
        let mut pc = open(dir.path());
        let mut v = vec![pc.chain().tip_hash()];
        v.extend(grow(&mut pc, 80, 0).iter().map(|b| b.header.hash()));
        pc.verify_all().unwrap(); // healthy to begin with
        v
    };
    tamper(dir.path(), |w| {
        let mut t = w.open_table(TableDefinition::<&[u8], &[u8]>::new("active")).unwrap();
        let other = hashes[11];
        t.insert(10u64.to_be_bytes().as_slice(), other.as_slice()).unwrap(); // deep: beyond the 64 spot-checked links
    });
    match PersistentChain::open(Params::regtest(), dir.path(), &genesis, NOW) {
        Ok(pc) => assert!(matches!(pc.verify_all(), Err(StoreError::Corrupt(_))), "the audit must notice row 10"),
        Err(e) => assert!(matches!(e, StoreError::Corrupt(_)), "{e:?}"),
    }
}

#[test]
fn a_wrong_stored_work_value_is_caught_by_the_audit() {
    use redb::{ReadableTable, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let blocks = {
        let mut pc = open(dir.path());
        let b = grow(&mut pc, 80, 0);
        pc.verify_all().unwrap();
        b
    };
    let key = blocks[4].header.hash(); // height 5
    tamper(dir.path(), |w| {
        let mut t = w.open_table(TableDefinition::<&[u8], &[u8]>::new("index")).unwrap();
        let mut v = t.get(key.as_slice()).unwrap().unwrap().value().to_vec();
        v[84 + 8 + 31] ^= 0x01; // lowest byte of the 32-byte cumulative work
        t.insert(key.as_slice(), v.as_slice()).unwrap();
    });
    match PersistentChain::open(Params::regtest(), dir.path(), &genesis, NOW) {
        Ok(pc) => assert!(matches!(pc.verify_all(), Err(StoreError::Corrupt(_)))),
        Err(e) => assert!(matches!(e, StoreError::Corrupt(_)), "{e:?}"),
    }
}

#[test]
fn redb_integrity_check_runs_on_a_closed_directory() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut pc = open(dir.path());
        grow(&mut pc, 5, 0);
    }
    assert!(PersistentChain::check_database(dir.path()).unwrap());
}

// ───────────── stored-data inconsistency is not a verdict on a nonblock ─────────────

use nothings_chain::chain::{Backing, BackingError, EntryData, MemoryBacking, Undo, UtxoEntry};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// A backing that, once armed by reading `trigger`, forgets the entry of `target`.
struct Flaky {
    inner: MemoryBacking,
    trigger: Mutex<Hash256>,
    target: Mutex<Hash256>,
    hidden: AtomicBool,
}

impl Backing for Flaky {
    fn put_nonblock(&self, h: &Hash256, e: &EntryData, nb: &std::sync::Arc<Nonblock>) -> Result<(), BackingError> {
        self.inner.put_nonblock(h, e, nb)
    }
    fn get_entry(&self, h: &Hash256) -> Result<Option<EntryData>, BackingError> {
        if self.hidden.load(Ordering::SeqCst) && *h == *self.target.lock().unwrap() {
            return Ok(None);
        }
        self.inner.get_entry(h)
    }
    fn mark_invalid(&self, h: &Hash256) -> Result<(), BackingError> {
        self.inner.mark_invalid(h)
    }
    fn get_nonblock(&self, h: &Hash256) -> Result<std::sync::Arc<Nonblock>, BackingError> {
        if *h == *self.trigger.lock().unwrap() {
            self.hidden.store(true, Ordering::SeqCst);
        }
        self.inner.get_nonblock(h)
    }
    fn put_undo(&self, h: &Hash256, height: u64, u: &std::sync::Arc<Undo>) -> Result<(), BackingError> {
        self.inner.put_undo(h, height, u)
    }
    fn get_undo(&self, h: &Hash256) -> Result<std::sync::Arc<Undo>, BackingError> {
        self.inner.get_undo(h)
    }
    fn available_from(&self) -> u64 {
        self.inner.available_from()
    }
    fn get_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, BackingError> {
        self.inner.get_utxo(op)
    }
    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        self.inner.all_utxos()
    }
}

#[test]
fn missing_stored_data_mid_reorg_rolls_back_and_condemns_no_one() {
    let params = Params::regtest();
    let genesis = genesis_block(b"storage tests");
    let backing = std::sync::Arc::new(Flaky { inner: MemoryBacking::default(), trigger: Mutex::new([0; 32]), target: Mutex::new([0; 32]), hidden: AtomicBool::new(false) });
    let mut c = Chain::with_backing(params.clone(), &genesis, NOW, backing.clone()).unwrap();
    let g = c.tip_hash();
    let mut a_tip = g;
    for h in 1..=3u64 {
        let b = mk_on(&c, a_tip, h, 0, vec![], 0);
        c.accept_nonblock(&b, NOW).unwrap();
        a_tip = b.header.hash();
    }
    let mut parent = g;
    let mut side = Vec::new();
    for h in 1..=3u64 {
        let b = mk_on(&c, parent, h, 7, vec![], 0);
        assert_eq!(c.accept_nonblock(&b, NOW), Ok(Outcome::SideBranch));
        parent = b.header.hash();
        side.push(parent);
    }
    let b4 = mk_on(&c, parent, 4, 7, vec![], 0);
    *backing.target.lock().unwrap() = side[0]; // forgotten as soon as the reorg starts
    *backing.trigger.lock().unwrap() = b4.header.hash();
    assert_eq!(c.accept_nonblock(&b4, NOW), Err(ChainError::Inconsistent));
    backing.hidden.store(false, Ordering::SeqCst);
    *backing.trigger.lock().unwrap() = [0; 32]; // the fault is over
    assert_eq!(c.tip_hash(), a_tip, "rolled back to the previous chain");
    assert!(side.iter().all(|h| !c.is_invalid(h)), "missing data must not mark nonblocks invalid");
    assert!(!c.is_invalid(&b4.header.hash()));
    // With the data back, the same branch wins on its next block.
    let b5 = mk_on(&c, b4.header.hash(), 5, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&b5, NOW), Ok(Outcome::Reorg { disconnected: 3, connected: 5 }));
}

// ───────────── consistent snapshots; no hidden O(chain) work ─────────────

#[test]
fn a_snapshot_stays_consistent_across_reorganisations() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = genesis_block(b"storage tests");
    let mut pc = PersistentChain::open_with(Params::regtest(), dir.path(), &genesis, NOW + 100_000, cfg_default()).unwrap();
    grow(&mut pc, 12, 0);
    let reader = pc.reader();
    let stop = AtomicBool::new(false);
    let checks = AtomicU64::new(0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                let snap = reader.snapshot().unwrap();
                let best = snap.best_hash().unwrap().unwrap();
                let height = snap.entry(&best).unwrap().unwrap().height;
                assert_eq!(snap.hash_at(height).unwrap(), Some(best), "tip row matches best within one snapshot");
                assert_eq!(snap.hash_at(height + 1).unwrap(), None, "nothing above the tip");
                let mut want = best;
                for h in (height.saturating_sub(8)..=height).rev() {
                    assert_eq!(snap.hash_at(h).unwrap(), Some(want));
                    want = snap.entry(&want).unwrap().unwrap().prev;
                }
                checks.fetch_add(1, Ordering::Relaxed);
            }
        });
        // 25 reorganisations of depth 2 while the reader keeps checking.
        for i in 0..25u64 {
            let height = pc.chain().height();
            let mut parent = pc.chain().hash_at(height - 2).unwrap();
            for k in 1..=3u64 {
                let b = mk(&pc, parent, height - 2 + k, 100 + i, vec![], 0);
                pc.accept_nonblock(&b, NOW + 100_000).unwrap();
                parent = b.header.hash();
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(checks.load(Ordering::Relaxed) > 10, "only {} snapshot checks ran", checks.load(Ordering::Relaxed));
    pc.verify_all().unwrap();
}

struct Counting {
    inner: MemoryBacking,
    entry_reads: AtomicU64,
}

impl Backing for Counting {
    fn put_nonblock(&self, h: &Hash256, e: &EntryData, nb: &std::sync::Arc<Nonblock>) -> Result<(), BackingError> {
        self.inner.put_nonblock(h, e, nb)
    }
    fn get_entry(&self, h: &Hash256) -> Result<Option<EntryData>, BackingError> {
        self.entry_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get_entry(h)
    }
    fn mark_invalid(&self, h: &Hash256) -> Result<(), BackingError> {
        self.inner.mark_invalid(h)
    }
    fn get_nonblock(&self, h: &Hash256) -> Result<std::sync::Arc<Nonblock>, BackingError> {
        self.inner.get_nonblock(h)
    }
    fn put_undo(&self, h: &Hash256, height: u64, u: &std::sync::Arc<Undo>) -> Result<(), BackingError> {
        self.inner.put_undo(h, height, u)
    }
    fn get_undo(&self, h: &Hash256) -> Result<std::sync::Arc<Undo>, BackingError> {
        self.inner.get_undo(h)
    }
    fn available_from(&self) -> u64 {
        self.inner.available_from()
    }
    fn get_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, BackingError> {
        self.inner.get_utxo(op)
    }
    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, BackingError> {
        self.inner.all_utxos()
    }
}

#[test]
fn accepting_a_nonblock_costs_the_same_number_of_entry_reads_at_any_height() {
    let params = Params::regtest();
    let genesis = genesis_block(b"storage tests");
    let now = T0 + 3_000 * 600;
    let backing = std::sync::Arc::new(Counting { inner: MemoryBacking::default(), entry_reads: AtomicU64::new(0) });
    let mut c = Chain::with_backing(params, &genesis, now, backing.clone()).unwrap();
    let mut worst_at = std::collections::BTreeMap::new();
    for h in 1..=2_000u64 {
        let b = mk_on(&c, c.tip_hash(), h, 0, vec![], 0);
        let before = backing.entry_reads.load(Ordering::Relaxed);
        c.accept_nonblock(&b, now).unwrap();
        let used = backing.entry_reads.load(Ordering::Relaxed) - before;
        let bucket = if h <= 100 {
            "low"
        } else if h > 1_900 {
            "high"
        } else {
            "mid"
        };
        let w = worst_at.entry(bucket).or_insert(0u64);
        *w = (*w).max(used);
    }
    let (low, high) = (worst_at["low"], worst_at["high"]);
    assert!(low <= 40 && high <= 40, "entry reads per accepted nonblock: low {low}, high {high}");
    assert!(high <= low + 4, "cost must not grow with chain length: {low} -> {high}");
}
