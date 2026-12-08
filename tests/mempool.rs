mod common;
use common::{Keypair, key, lock, set_pubkey, sig_mut};
use nothings_chain::chain::{AppliedChange, Chain, Outcome};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{DEFAULT_MIN_FEE_PER_KB, FeeSpeed, Mempool, MempoolConfig, MempoolError, fee_for};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::storage::PersistentChain;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn mine_on(c: &Chain, parent: Hash256, height: u64, salt: u64, txs: Vec<Transaction>, fees: u64) -> Nonblock {
    let p = &c.params;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + fees, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

/// A chain of `n` empty nonblocks whose coinbases (all paying key 1) are matured.
fn funded_chain(n: u64) -> (Chain, Vec<Nonblock>) {
    let p = Params { halving_interval: 1_000, ..Params::regtest() };
    let mut g = genesis::build(&p, T0, b"mempool tests", 0);
    assert!(g.mine());
    let mut c = Chain::new(p, &g, NOW + 100_000).unwrap();
    let mut blocks = Vec::new();
    for h in 1..=n {
        let b = mine_on(&c, c.tip_hash(), h, 0, vec![], 0);
        c.accept_nonblock(&b, NOW + 100_000).unwrap();
        blocks.push(b);
    }
    c.take_events();
    (c, blocks)
}

fn coinbase_op(b: &Nonblock) -> (OutPoint, u64) {
    (OutPoint { txid: b.txs[0].txid(), vout: 0 }, b.txs[0].outputs[0].value)
}

/// The fee numbers in these tests were chosen for ~170-byte classical transactions. A hybrid-signed
/// input is ~3.9 KB, so every fee is multiplied by this to keep the same relations to the floor.
const FEE_SCALE: u64 = 24;

fn spend(c: &Chain, op: OutPoint, value_in: u64, from: &Keypair, to: &Keypair, fee: u64, memo: Vec<u8>) -> Transaction {
    let fee = fee * FEE_SCALE;
    let mut tx = Transaction { version: Transaction::VERSION, inputs: vec![TxIn::key(op, from.public())], outputs: vec![TxOut { value: value_in - fee, lock: lock(to) }], memo, lock_time: 0 };
    tx.sign_input(0, from, c.params.chain_id, &[value_in]);
    tx
}

/// Feed the chain's latest changes to the mempool.
fn sync(m: &mut Mempool, c: &mut Chain) {
    let changes = AppliedChange::from_events(&c.take_events());
    m.apply_changes(c, &changes, NOW);
}

fn pool(c: &Chain) -> Mempool {
    Mempool::new(MempoolConfig::for_params(&c.params))
}

fn size(tx: &Transaction) -> u64 {
    tx.encode().len() as u64
}

#[test]
fn accepts_a_good_transaction_and_enforces_each_policy_rule() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.rbf = false; // with replacement on, the "double spend" below would be a valid replacement
    let mut m = Mempool::new(cfg);
    let (op, val) = coinbase_op(&b[0]);
    let good = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    let acc = m.accept(&c, good.clone(), NOW).unwrap();
    assert_eq!((acc.fee, acc.size as u64), (1_000 * FEE_SCALE, size(&good)));
    assert_eq!(m.accept(&c, good.clone(), NOW), Err(MempoolError::AlreadyKnown));

    // Same input again with a different output: a double spend, refused (no RBF).
    let dbl = spend(&c, op, val, &key(1), &key(3), 5_000, vec![]);
    assert_eq!(m.accept(&c, dbl, NOW), Err(MempoolError::Conflict(good.txid())));

    let (op2, val2) = coinbase_op(&b[1]);
    // fee floor: 10 units per kB
    let cheap = spend(&c, op2, val2, &key(1), &key(2), 1, vec![]);
    assert_eq!(m.accept(&c, cheap.clone(), NOW), Err(MempoolError::FeeTooLow { required: fee_for(size(&cheap) as usize, DEFAULT_MIN_FEE_PER_KB), paid: FEE_SCALE }));
    // dust
    let mut dust = spend(&c, op2, val2, &key(1), &key(2), 1_000, vec![]);
    dust.outputs[0].value = 100;
    dust.sign_input(0, &key(1), c.params.chain_id, &[val2]);
    assert_eq!(m.accept(&c, dust, NOW), Err(MempoolError::Dust));
    // wrong key
    let mut wrong = spend(&c, op2, val2, &key(9), &key(2), 1_000, vec![]);
    set_pubkey(&mut wrong, 0, key(9).public());
    wrong.sign_input(0, &key(9), c.params.chain_id, &[val2]);
    assert_eq!(m.accept(&c, wrong, NOW), Err(MempoolError::WrongLock));
    // forged signature
    let mut forged = spend(&c, op2, val2, &key(1), &key(2), 1_000, vec![]);
    sig_mut(&mut forged, 0)[3] ^= 1;
    assert_eq!(m.accept(&c, forged, NOW), Err(MempoolError::BadSignature));
    // unknown input
    let ghost = spend(&c, OutPoint { txid: [7; 32], vout: 0 }, 10_000_000, &key(1), &key(2), 1_000, vec![]);
    assert_eq!(m.accept(&c, ghost, NOW), Err(MempoolError::MissingInput));
    // not final yet
    let mut locked = spend(&c, op2, val2, &key(1), &key(2), 1_000, vec![]);
    locked.lock_time = 500;
    locked.sign_input(0, &key(1), c.params.chain_id, &[val2]);
    assert_eq!(m.accept(&c, locked, NOW), Err(MempoolError::NotFinal));
    // coinbases are never relayed
    assert_eq!(m.accept(&c, b[2].txs[0].clone(), NOW), Err(MempoolError::Coinbase));
    // overspending
    let mut over = spend(&c, op2, val2, &key(1), &key(2), 1_000, vec![]);
    over.outputs[0].value = val2 + 1;
    over.sign_input(0, &key(1), c.params.chain_id, &[val2]);
    assert_eq!(m.accept(&c, over, NOW), Err(MempoolError::Overspend));
    assert_eq!(m.len(), 1);
}

#[test]
fn immature_coinbase_is_refused_until_it_matures() {
    let (c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[11]); // height 12, tip is 12: next block 13, age 1 < 5
    let tx = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    assert_eq!(m.accept(&c, tx, NOW), Err(MempoolError::Immature));
    let (op, val) = coinbase_op(&b[7]); // height 8: next block 13, age 5 == maturity
    let tx = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    assert!(m.accept(&c, tx, NOW).is_ok());
}

#[test]
fn small_images_fit_and_policy_is_stricter_than_consensus() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let image = |n: usize| -> Vec<u8> {
        let mut v = vec![0x01u8]; // kind: image/webp (docs/MEMO.md)
        v.extend((0..n).map(|i| (i % 253) as u8)); // raw bytes, no base64
        v
    };
    let (op, val) = coinbase_op(&b[0]);
    let avatar = spend(&c, op, val, &key(1), &key(2), 30_000, image(20_000));
    let acc = m.accept(&c, avatar.clone(), NOW).unwrap();
    assert!(acc.size > 57_000 && acc.size < 58_000, "{}", acc.size);

    // 40 KB: valid for consensus, but not relayed by default.
    let (op2, val2) = coinbase_op(&b[1]);
    let big = spend(&c, op2, val2, &key(1), &key(2), 60_000, image(40_000));
    assert_eq!(big.check(), Ok(()));
    assert_eq!(m.accept(&c, big.clone(), NOW), Err(MempoolError::MemoTooLarge));
    // Over 64 KiB is invalid everywhere.
    let huge = spend(&c, op2, val2, &key(1), &key(2), 90_000, image(70_000));
    assert!(matches!(m.accept(&c, huge, NOW), Err(MempoolError::Tx(_))));

    // A miner can still include the 40 KB one: the nonblock is consensus-valid.
    let t = mine_on(&c, c.tip_hash(), 13, 0, vec![avatar, big], 90_000);
    assert_eq!(c.accept_nonblock(&t, NOW + 100_000), Ok(Outcome::Extended));
}

#[test]
fn chains_of_unconfirmed_transactions_are_allowed_within_limits() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_ancestors = 3;
    let mut m = Mempool::new(cfg);
    let (op, mut val) = coinbase_op(&b[0]);
    let mut from = key(1);
    let mut prev = op;
    let mut accepted = 0;
    for i in 0..6u8 {
        let to = key(10 + i);
        let tx = spend(&c, prev, val, &from, &to, 1_000, vec![]);
        match m.accept(&c, tx.clone(), NOW) {
            Ok(_) => {
                accepted += 1;
                prev = OutPoint { txid: tx.txid(), vout: 0 };
                val -= 1_000 * FEE_SCALE;
                from = to;
            }
            Err(e) => {
                assert_eq!(e, MempoolError::TooManyAncestors, "after {accepted} accepted");
                break;
            }
        }
    }
    assert_eq!(accepted, 4, "a chain of 4: the 4th has 3 ancestors, the 5th would have 4");
}

#[test]
fn a_full_mempool_evicts_the_cheapest_and_refuses_cheaper_newcomers() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    let one = {
        let (op, val) = coinbase_op(&b[0]);
        size(&spend(&c, op, val, &key(1), &key(2), 1_000, vec![]))
    };
    cfg.max_bytes = (one * 3) as usize; // room for exactly three
    let mut m = Mempool::new(cfg);
    let rates = [3_000u64, 2_000, 1_000]; // fees: 3 distinct rates
    let mut ids = Vec::new();
    for (i, fee) in rates.iter().enumerate() {
        let (op, val) = coinbase_op(&b[i]);
        let tx = spend(&c, op, val, &key(1), &key(2), *fee, vec![]);
        ids.push(tx.txid());
        m.accept(&c, tx, NOW).unwrap();
    }
    assert_eq!(m.len(), 3);
    // A cheaper newcomer is refused...
    let (op, val) = coinbase_op(&b[3]);
    let low = spend(&c, op, val, &key(1), &key(2), 500, vec![]);
    assert_eq!(m.accept(&c, low, NOW), Err(MempoolError::MempoolFull));
    // ...a richer one pushes out the cheapest.
    let rich = spend(&c, op, val, &key(1), &key(2), 9_000, vec![]);
    m.accept(&c, rich, NOW).unwrap();
    assert_eq!(m.len(), 3);
    assert!(!m.contains(&ids[2]) && m.contains(&ids[0]) && m.contains(&ids[1]));
}

#[test]
fn the_fee_estimate_stays_at_the_floor_until_the_mempool_outgrows_the_next_nonblocks() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    let probe = {
        let (op, val) = coinbase_op(&b[0]);
        size(&spend(&c, op, val, &key(1), &key(2), 1_000, vec![]))
    };
    cfg.nonblock_bytes = (probe * 2) as usize + 2_000; // a nonblock carries about 2 such transactions
    let mut m = Mempool::new(cfg);
    assert_eq!(m.estimate_fee_rate(1), DEFAULT_MIN_FEE_PER_KB, "empty mempool: the floor");
    assert_eq!(m.fee_rate_for(FeeSpeed::Slow), DEFAULT_MIN_FEE_PER_KB);
    assert_eq!(m.fee_rate_for(FeeSpeed::Normal), DEFAULT_MIN_FEE_PER_KB);
    assert_eq!(m.fee_rate_for(FeeSpeed::Fast), 2 * DEFAULT_MIN_FEE_PER_KB, "fast is ahead even of an empty pool");
    assert_eq!(m.fee_rate_for(FeeSpeed::Manual(1)), DEFAULT_MIN_FEE_PER_KB, "never below the floor");
    assert_eq!(m.fee_rate_for(FeeSpeed::Manual(500)), 500);
    let fees = [2_000u64, 4_000, 6_000, 8_000, 10_000]; // rates rising with index
    for (i, fee) in fees.iter().enumerate() {
        let (op, val) = coinbase_op(&b[i]);
        m.accept(&c, spend(&c, op, val, &key(1), &key(2), *fee, vec![]), NOW).unwrap();
    }
    // 5 transactions, capacity of one nonblock is about 2: the going rate is above the floor,
    // just above the marginal (3rd best) transaction.
    let one_block = m.estimate_fee_rate(1);
    let marginal = (6_000 * FEE_SCALE * 1000).div_ceil(probe) + 1;
    assert_eq!(one_block, marginal);
    assert!(m.estimate_fee_rate(3) < one_block || m.estimate_fee_rate(3) == DEFAULT_MIN_FEE_PER_KB, "more patience is never dearer");
    assert_eq!(m.estimate_fee_rate(10), DEFAULT_MIN_FEE_PER_KB, "plenty of room for ten nonblocks: the floor again");
    let (slow, normal, fast) = (m.fee_rate_for(FeeSpeed::Slow), m.fee_rate_for(FeeSpeed::Normal), m.fee_rate_for(FeeSpeed::Fast));
    assert!(slow <= normal && normal <= one_block && one_block < fast, "{slow} {normal} {one_block} {fast}");
    assert_eq!(FeeSpeed::parse("fast"), Some(FeeSpeed::Fast));
    assert_eq!(FeeSpeed::parse("250"), Some(FeeSpeed::Manual(250)));
    assert_eq!(FeeSpeed::parse("0"), None);
    assert_eq!(FeeSpeed::parse("quick"), None);
}

#[test]
fn a_template_is_valid_best_first_parents_first_and_confirms_the_pool() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let mut txs = Vec::new();
    for (i, fee) in [3_000u64, 9_000, 6_000].iter().enumerate() {
        let (op, val) = coinbase_op(&b[i]);
        let tx = spend(&c, op, val, &key(1), &key(2), *fee, vec![]);
        m.accept(&c, tx.clone(), NOW).unwrap();
        txs.push(tx);
    }
    // a child that pays the most, but must follow its parent
    let parent = &txs[0]; // fee 3000
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);
    m.accept(&c, child.clone(), NOW).unwrap();

    let t = m.template(c.params.max_nonblock_bytes - 2_000);
    assert_eq!(t.txs.len(), 4);
    let pos = |tx: &Transaction| t.txs.iter().position(|x| x.txid() == tx.txid()).unwrap();
    assert!(pos(parent) < pos(&child), "parents come first");
    assert!(pos(&txs[1]) < pos(&txs[2]), "better rate first among independent transactions");
    assert_eq!(t.fees, (3_000 + 9_000 + 6_000 + 50_000) * FEE_SCALE);

    let nb = mine_on(&c, c.tip_hash(), 13, 0, t.txs.iter().map(|x| (**x).clone()).collect(), t.fees);
    assert_eq!(c.accept_nonblock(&nb, NOW + 100_000), Ok(Outcome::Extended));
    sync(&mut m, &mut c);
    assert!(m.is_empty(), "everything was confirmed");

    // A byte budget too small for everything takes the best that fits.
    let (c2, b2) = funded_chain(12);
    let mut m2 = pool(&c2);
    for (i, fee) in [3_000u64, 9_000, 6_000].iter().enumerate() {
        let (op, val) = coinbase_op(&b2[i]);
        m2.accept(&c2, spend(&c2, op, val, &key(1), &key(2), *fee, vec![]), NOW).unwrap();
    }
    let one = m2.template(usize::MAX).txs.iter().map(|t| size(t)).max().unwrap() as usize;
    let small = m2.template(one * 2);
    assert_eq!(small.txs.len(), 2);
    assert_eq!(small.fees, (9_000 + 6_000) * FEE_SCALE);
}

#[test]
fn a_reorganisation_gives_transactions_back_and_drops_the_dead_ones() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let tx = spend(&c, op, val, &key(1), &key(2), 4_000, vec![]);
    // Branch A confirms `tx` in nonblock 13.
    let a13 = mine_on(&c, c.tip_hash(), 13, 0, vec![tx.clone()], 4_000);
    let fork = c.tip_hash();
    assert_eq!(c.accept_nonblock(&a13, NOW + 100_000), Ok(Outcome::Extended));
    sync(&mut m, &mut c);
    assert!(m.is_empty());

    // Branch B (heavier, without `tx`) replaces it.
    let b13 = mine_on(&c, fork, 13, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&b13, NOW + 100_000), Ok(Outcome::SideBranch));
    let b14 = mine_on(&c, b13.header.hash(), 14, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&b14, NOW + 100_000), Ok(Outcome::Reorg { disconnected: 1, connected: 2 }));
    sync(&mut m, &mut c);
    assert!(m.contains(&tx.txid()), "the unconfirmed transaction is back");

    // A conflicting spend confirmed on the new chain removes it again.
    let rival = spend(&c, op, val, &key(1), &key(5), 7_000, vec![]);
    let b15 = mine_on(&c, c.tip_hash(), 15, 9, vec![rival], 7_000);
    assert_eq!(c.accept_nonblock(&b15, NOW + 100_000), Ok(Outcome::Extended));
    sync(&mut m, &mut c);
    assert!(m.is_empty(), "the double-spent transaction cannot stay");
}

#[test]
fn old_transactions_expire_with_their_descendants() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.expiry_secs = 1_000;
    let mut m = Mempool::new(cfg);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, parent.clone(), 100).unwrap();
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 1_000, vec![]);
    m.accept(&c, child, 900).unwrap(); // young, but its parent is old
    assert_eq!(m.expire(500), 0);
    assert_eq!(m.expire(1_200), 2, "the child goes with its parent");
    assert!(m.is_empty());
}

#[test]
fn the_mempool_survives_a_restart_and_drops_what_became_invalid() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mempool.dat");
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 2_000, vec![]);
    m.accept(&c, parent.clone(), NOW).unwrap();
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 2_000, vec![]);
    m.accept(&c, child.clone(), NOW).unwrap();
    let (op2, val2) = coinbase_op(&b[1]);
    let other = spend(&c, op2, val2, &key(1), &key(2), 3_000, b"hello".to_vec());
    m.accept(&c, other.clone(), NOW).unwrap();
    m.save(&path).unwrap();

    // Restart: everything comes back, parents before children.
    let mut fresh = pool(&c);
    assert_eq!(fresh.load(&path, &c, NOW).unwrap(), 3);
    assert!(fresh.contains(&parent.txid()) && fresh.contains(&child.txid()) && fresh.contains(&other.txid()));

    // While the node was off, `other`'s input was spent on chain: it is dropped on load.
    let rival = spend(&c, op2, val2, &key(1), &key(7), 9_000, vec![]);
    let t = mine_on(&c, c.tip_hash(), 13, 0, vec![rival], 9_000);
    c.accept_nonblock(&t, NOW + 100_000).unwrap();
    let mut after = pool(&c);
    assert_eq!(after.load(&path, &c, NOW).unwrap(), 2);
    assert!(!after.contains(&other.txid()));

    // A damaged or missing file is reported or ignored, never trusted.
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    assert!(pool(&c).load(&path, &c, NOW).is_err());
    assert_eq!(pool(&c).load(&dir.path().join("nothing.dat"), &c, NOW).unwrap(), 0);
}

#[test]
fn the_mempool_follows_a_persistent_chain() {
    let dir = tempfile::tempdir().unwrap();
    let p = Params { halving_interval: 1_000, ..Params::regtest() };
    let mut g = genesis::build(&p, T0, b"mempool tests", 0);
    assert!(g.mine());
    let now = NOW + 100_000;
    let mut pc = PersistentChain::open(p.clone(), dir.path(), &g, now).unwrap();
    let mut blocks = Vec::new();
    for h in 1..=12u64 {
        let b = mine_on(pc.chain(), pc.chain().tip_hash(), h, 0, vec![], 0);
        pc.accept_nonblock(&b, now).unwrap();
        blocks.push(b);
    }
    let _ = pc.drain_changes();
    let mut m = pool(pc.chain());
    let (op, val) = coinbase_op(&blocks[0]);
    let tx = spend(pc.chain(), op, val, &key(1), &key(2), 1_500, vec![]);
    m.accept(pc.chain(), tx.clone(), NOW).unwrap();
    let t = m.template(1_000_000);
    let nb = mine_on(pc.chain(), pc.chain().tip_hash(), 13, 0, t.txs.iter().map(|x| (**x).clone()).collect(), t.fees);
    assert_eq!(pc.accept_nonblock(&nb, now).unwrap(), Outcome::Extended);
    let changes = pc.drain_changes();
    m.apply_changes(pc.chain(), &changes, NOW);
    assert!(m.is_empty());
    assert!(pc.drain_changes().is_empty(), "the feed is drained once");
}

// ───────────── interactions with eviction, reorganisations and the change feed ─────────────

#[test]
fn eviction_never_removes_the_parent_of_the_newcomer() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]); // the cheapest thing in the pool
    let one = size(&parent) as usize;
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);
    assert_eq!(size(&child) as usize, one);

    // Room for two: parent + another; the rich child makes the pool overflow.
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_bytes = one * 2 + 10;
    let mut m = Mempool::new(cfg);
    m.accept(&c, parent.clone(), NOW).unwrap();
    let (op1, val1) = coinbase_op(&b[1]);
    let other = spend(&c, op1, val1, &key(1), &key(2), 3_000, vec![]);
    m.accept(&c, other.clone(), NOW).unwrap();
    m.accept(&c, child.clone(), NOW).unwrap();
    assert!(m.contains(&parent.txid()), "the parent must survive");
    assert!(m.contains(&child.txid()));
    assert!(!m.contains(&other.txid()), "the unrelated, cheaper transaction is the one evicted");
    m.check_consistency().unwrap();
    let t = m.template_for_next();
    let pos = |tx: &Transaction| t.txs.iter().position(|x| x.txid() == tx.txid());
    assert!(pos(&parent).unwrap() < pos(&child).unwrap(), "and the child can be mined after it");

    // Room for one: the child could only fit by evicting its own parent: refused, nothing lost.
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_bytes = one + 10;
    let mut m = Mempool::new(cfg);
    m.accept(&c, parent.clone(), NOW).unwrap();
    assert_eq!(m.accept(&c, child, NOW), Err(MempoolError::MempoolFull));
    assert!(m.contains(&parent.txid()));
    m.check_consistency().unwrap();
}

#[test]
fn a_parent_that_returns_after_a_reorg_is_linked_to_its_waiting_child() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let t = spend(&c, op, val, &key(1), &key(2), 4_000, vec![]);
    let a13 = mine_on(&c, c.tip_hash(), 13, 0, vec![t.clone()], 4_000);
    let fork = c.tip_hash();
    assert_eq!(c.accept_nonblock(&a13, NOW + 100_000), Ok(Outcome::Extended));
    sync(&mut m, &mut c);
    // While `t` is confirmed, a child of it enters the pool with no unconfirmed parent.
    let child = spend(&c, OutPoint { txid: t.txid(), vout: 0 }, t.outputs[0].value, &key(2), &key(3), 2_000, vec![]);
    m.accept(&c, child.clone(), NOW).unwrap();

    // Reorganise `t` away: it returns, and must be linked to the child already waiting.
    let b13 = mine_on(&c, fork, 13, 9, vec![], 0);
    c.accept_nonblock(&b13, NOW + 100_000).unwrap();
    let b14 = mine_on(&c, b13.header.hash(), 14, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&b14, NOW + 100_000), Ok(Outcome::Reorg { disconnected: 1, connected: 2 }));
    sync(&mut m, &mut c);
    assert!(m.contains(&t.txid()) && m.contains(&child.txid()));
    m.check_consistency().unwrap();

    let tpl = m.template_for_next();
    let pos = |tx: &Transaction| tpl.txs.iter().position(|x| x.txid() == tx.txid()).unwrap();
    assert!(pos(&t) < pos(&child), "the parent precedes its child in the template");
    let nb = mine_on(&c, c.tip_hash(), 15, 0, tpl.txs.iter().map(|x| (**x).clone()).collect(), tpl.fees);
    assert_eq!(c.accept_nonblock(&nb, NOW + 100_000), Ok(Outcome::Extended), "and that nonblock is valid");
    sync(&mut m, &mut c);
    assert!(m.is_empty());
}

#[test]
fn a_nonblock_connected_and_rolled_back_inside_one_feed_leaves_the_pool_alone() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let t = spend(&c, op, val, &key(1), &key(2), 4_000, vec![]);
    m.accept(&c, t.clone(), NOW).unwrap();
    let a13 = mine_on(&c, c.tip_hash(), 13, 0, vec![t.clone()], 4_000);
    let fork = c.tip_hash();
    c.accept_nonblock(&a13, NOW + 100_000).unwrap();
    let b13 = mine_on(&c, fork, 13, 9, vec![], 0);
    c.accept_nonblock(&b13, NOW + 100_000).unwrap();
    let b14 = mine_on(&c, b13.header.hash(), 14, 9, vec![], 0);
    c.accept_nonblock(&b14, NOW + 100_000).unwrap();
    // One feed: Connected(a13), Disconnected(a13), Connected(b13), Connected(b14).
    let feed = AppliedChange::from_events(&c.take_events());
    assert_eq!(feed.len(), 4);
    m.apply_changes(&c, &feed, NOW);
    assert!(m.contains(&t.txid()), "t is unconfirmed on the final chain and must stay");
    m.check_consistency().unwrap();
}

#[test]
fn a_lost_feed_is_repaired_by_a_resync() {
    let (mut c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op0, val0) = coinbase_op(&b[0]);
    let (op1, val1) = coinbase_op(&b[1]);
    let confirmed = spend(&c, op0, val0, &key(1), &key(2), 4_000, vec![]);
    let waiting = spend(&c, op1, val1, &key(1), &key(2), 4_000, vec![]);
    m.accept(&c, confirmed.clone(), NOW).unwrap();
    m.accept(&c, waiting.clone(), NOW).unwrap();
    let nb = mine_on(&c, c.tip_hash(), 13, 0, vec![confirmed.clone()], 4_000);
    c.accept_nonblock(&nb, NOW + 100_000).unwrap();
    c.take_events(); // the events never reach the mempool
    m.apply_changes(&c, &[AppliedChange::Resync], NOW);
    assert!(!m.contains(&confirmed.txid()) && m.contains(&waiting.txid()));
    m.check_consistency().unwrap();
}

#[test]
fn the_change_feed_is_bounded_when_nobody_drains_it() {
    let dir = tempfile::tempdir().unwrap();
    let p = Params { halving_interval: 1_000, ..Params::regtest() };
    let mut g = genesis::build(&p, T0, b"mempool tests", 0);
    assert!(g.mine());
    let now = NOW + 100_000;
    let mut pc = PersistentChain::open(p, dir.path(), &g, now).unwrap();
    pc.set_change_feed_limit(5);
    for h in 1..=12u64 {
        let b = mine_on(pc.chain(), pc.chain().tip_hash(), h, 0, vec![], 0);
        pc.accept_nonblock(&b, now).unwrap();
    }
    assert_eq!(pc.drain_changes(), vec![AppliedChange::Resync], "collapsed instead of growing without end");
    let b = mine_on(pc.chain(), pc.chain().tip_hash(), 13, 0, vec![], 0);
    pc.accept_nonblock(&b, now).unwrap();
    assert_eq!(pc.drain_changes(), vec![AppliedChange::Connected(b.header.hash())], "and normal again after a drain");
}

#[test]
fn one_parent_cannot_collect_more_descendants_than_the_limit() {
    let (c, b) = funded_chain(12);
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_descendants = 3;
    let mut m = Mempool::new(cfg);
    let (op, val) = coinbase_op(&b[0]);
    // A parent with five outputs for key 2.
    let mut parent = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(op, key(1).public())],
        outputs: (0..5).map(|_| TxOut { value: 1_000_000, lock: lock(&key(2)) }).collect(),
        memo: vec![],
        lock_time: 0,
    };
    assert!(val > 5_000_000);
    parent.sign_input(0, &key(1), c.params.chain_id, &[val]);
    m.accept(&c, parent.clone(), NOW).unwrap();
    let mut results = Vec::new();
    for vout in 0..5u32 {
        let child = spend(&c, OutPoint { txid: parent.txid(), vout }, 1_000_000, &key(2), &key(3), 2_000, vec![]);
        results.push(m.accept(&c, child, NOW));
    }
    assert!(results[..3].iter().all(|r| r.is_ok()), "{results:?}");
    assert_eq!(results[3], Err(MempoolError::TooManyDescendants));
    assert_eq!(results[4], Err(MempoolError::TooManyDescendants));
    m.check_consistency().unwrap();
}

// ───────────── replace-by-fee ─────────────

fn mine_at(c: &Chain, parent: Hash256, height: u64, time: u64, txs: Vec<Transaction>, fees: u64) -> Nonblock {
    let p = &c.params;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + fees, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b = Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

#[test]
fn a_richer_transaction_replaces_the_one_it_conflicts_with() {
    let (c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let first = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, first.clone(), NOW).unwrap();
    let better = spend(&c, op, val, &key(1), &key(3), 5_000, vec![]); // same input, more fee
    let acc = m.accept(&c, better.clone(), NOW).unwrap();
    assert_eq!(acc.replaced, vec![first.txid()]);
    assert!(m.contains(&better.txid()) && !m.contains(&first.txid()));
    assert_eq!(m.spender_of(&op), Some(better.txid()));
    assert_eq!(m.len(), 1);
    m.check_consistency().unwrap();
}

#[test]
fn replacement_must_beat_the_rate_and_pay_for_what_it_displaces() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);

    // Rate rule: not strictly higher per byte -> refused (equal and lower).
    let mut m = pool(&c);
    let first = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, first.clone(), NOW).unwrap();
    let equal = spend(&c, op, val, &key(1), &key(3), 1_000, vec![]);
    assert_eq!(m.accept(&c, equal, NOW), Err(MempoolError::RbfFeeRateTooLow));
    let lower = spend(&c, op, val, &key(1), &key(3), 900, vec![]);
    assert_eq!(m.accept(&c, lower, NOW), Err(MempoolError::RbfFeeRateTooLow));
    assert!(m.contains(&first.txid()));

    // Absolute rule: a small transaction with a better RATE but less total fee than
    // the big one it would displace is refused.
    let mut m = pool(&c);
    let bulky = spend(&c, op, val, &key(1), &key(2), 2_000, vec![7u8; 20_000]); // ~57 KB
    m.accept(&c, bulky.clone(), NOW).unwrap();
    let slim = spend(&c, op, val, &key(1), &key(3), 1_800, vec![]); // ~37 KB: better rate, less total fee
    let required = 2_000 * FEE_SCALE + fee_for(size(&slim) as usize, DEFAULT_MIN_FEE_PER_KB);
    assert_eq!(m.accept(&c, slim, NOW), Err(MempoolError::RbfFeeTooLow { required, paid: 1_800 * FEE_SCALE }));
    // Paying the displaced fees plus its own relay cost is enough.
    let enough = spend(&c, op, val, &key(1), &key(3), 2_000 + 172, vec![]);
    assert!(m.accept(&c, enough, NOW).is_ok());
    m.check_consistency().unwrap();
}

#[test]
fn replacing_a_transaction_also_removes_its_descendants() {
    let (c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, parent.clone(), NOW).unwrap();
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 2_000, vec![]);
    m.accept(&c, child.clone(), NOW).unwrap();

    // Cheaper than parent+child together: refused.
    let cheap = spend(&c, op, val, &key(1), &key(4), 2_500, vec![]);
    assert!(matches!(m.accept(&c, cheap, NOW), Err(MempoolError::RbfFeeTooLow { .. })));
    // Pays for both: both go.
    let rich = spend(&c, op, val, &key(1), &key(4), 3_000 + 190 + 10, vec![]);
    let acc = m.accept(&c, rich.clone(), NOW).unwrap();
    let mut gone = acc.replaced.clone();
    gone.sort();
    let mut want = vec![parent.txid(), child.txid()];
    want.sort();
    assert_eq!(gone, want);
    assert_eq!(m.len(), 1);
    assert!(m.contains(&rich.txid()));
    m.check_consistency().unwrap();
}

#[test]
fn a_replacement_may_not_spend_what_it_replaces_nor_displace_too_many() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 2_000, vec![]);

    // Spends the child's output while conflicting with the parent: it would
    // depend on something it deletes.
    let mut m = pool(&c);
    m.accept(&c, parent.clone(), NOW).unwrap();
    m.accept(&c, child.clone(), NOW).unwrap();
    let (op1, val1) = coinbase_op(&b[1]);
    let _ = (op1, val1);
    let mut r = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(op, key(1).public()), TxIn::key(OutPoint { txid: child.txid(), vout: 0 }, key(3).public())],
        outputs: vec![TxOut { value: val + child.outputs[0].value - 1_000_000, lock: lock(&key(5)) }],
        memo: vec![],
        lock_time: 0,
    };
    let amounts = [val, child.outputs[0].value];
    r.sign_input(0, &key(1), c.params.chain_id, &amounts);
    r.sign_input(1, &key(3), c.params.chain_id, &amounts);
    assert_eq!(m.accept(&c, r, NOW), Err(MempoolError::RbfSpendsReplaced));
    m.check_consistency().unwrap();

    // Too many: parent with 5 children, limit of 3 replacements.
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_replacements = 3;
    let mut m = Mempool::new(cfg);
    let mut star = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(op, key(1).public())],
        outputs: (0..5).map(|_| TxOut { value: 1_000_000, lock: lock(&key(2)) }).collect(),
        memo: vec![],
        lock_time: 0,
    };
    star.sign_input(0, &key(1), c.params.chain_id, &[val]);
    m.accept(&c, star.clone(), NOW).unwrap();
    for vout in 0..2u32 {
        m.accept(&c, spend(&c, OutPoint { txid: star.txid(), vout }, 1_000_000, &key(2), &key(3), 2_000, vec![]), NOW).unwrap();
    }
    // star + 2 children = 3: allowed. Add a third child -> 4 would be displaced.
    m.accept(&c, spend(&c, OutPoint { txid: star.txid(), vout: 2 }, 1_000_000, &key(2), &key(3), 2_000, vec![]), NOW).unwrap();
    let rich = spend(&c, op, val, &key(1), &key(9), (val - 200_000) / FEE_SCALE, vec![]);
    assert_eq!(m.accept(&c, rich, NOW), Err(MempoolError::RbfTooManyReplacements));
    m.check_consistency().unwrap();
}

#[test]
fn a_replacement_can_make_room_in_a_full_pool() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let first = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_bytes = size(&first) as usize + 10; // exactly one fits
    let mut m = Mempool::new(cfg);
    m.accept(&c, first.clone(), NOW).unwrap();
    let better = spend(&c, op, val, &key(1), &key(3), 4_000, vec![]);
    assert!(m.accept(&c, better.clone(), NOW).is_ok(), "the displaced bytes count as freed");
    assert!(m.contains(&better.txid()) && !m.contains(&first.txid()));
    m.check_consistency().unwrap();
}

// ───────────── child pays for parent ─────────────

#[test]
fn a_rich_child_pulls_a_cheap_parent_into_the_nonblock() {
    let (c, b) = funded_chain(12);
    let (op0, val0) = coinbase_op(&b[0]);
    let parent = spend(&c, op0, val0, &key(1), &key(2), 200, vec![]); // cheap: ~1.1 per byte
    let one = size(&parent) as usize;
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);
    let (op1, val1) = coinbase_op(&b[1]);
    let middling = spend(&c, op1, val1, &key(1), &key(2), 10_000, vec![]); // ~55 per byte, beats the parent alone
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.nonblock_bytes = one * 2 + 2_000; // room for exactly two transactions
    let mut m = Mempool::new(cfg);
    for tx in [&parent, &child, &middling] {
        m.accept(&c, tx.clone(), NOW).unwrap();
    }
    let t = m.template_for_next();
    let ids: Vec<Hash256> = t.txs.iter().map(|x| x.txid()).collect();
    assert_eq!(ids, vec![parent.txid(), child.txid()], "package rate ~137 beats the middling transaction's ~55");
    assert_eq!(t.fees, (200 + 50_000) * FEE_SCALE);

    // Without the child the middling transaction wins the slot, as it should.
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.nonblock_bytes = one * 2 + 2_000;
    let mut m2 = Mempool::new(cfg);
    m2.accept(&c, parent.clone(), NOW).unwrap();
    m2.accept(&c, middling.clone(), NOW).unwrap();
    let ids: Vec<Hash256> = m2.template_for_next().txs.iter().map(|x| x.txid()).collect();
    assert_eq!(ids, vec![middling.txid(), parent.txid()]);
}

// ───────────── reorganisation vs coinbase maturity ─────────────

#[test]
fn a_shorter_but_heavier_chain_makes_a_coinbase_immature_again() {
    // Difficulty doubles on fast blocks, so a branch with fewer nonblocks can carry
    // more work. Its tip is lower, so a coinbase that was mature is not any more.
    let p = Params { retarget_interval: 2, coinbase_maturity: 8, halving_interval: 1_000, target_spacing_secs: 600, ..Params::regtest() };
    let now = NOW + 1_000_000;
    let mut g = genesis::build(&p, T0, b"maturity", 0);
    assert!(g.mine());
    let mut c = Chain::new(p, &g, now).unwrap();
    let b1 = mine_at(&c, c.tip_hash(), 1, T0 + 1, vec![], 0);
    c.accept_nonblock(&b1, now).unwrap();
    let fork = c.tip_hash();
    let mut time = T0 + 1;
    for h in 2..=10u64 {
        time += 600; // chain A: normal spacing, nonblocks 2..=10
        let b = mine_at(&c, c.tip_hash(), h, time, vec![], 0);
        c.accept_nonblock(&b, now).unwrap();
    }
    c.take_events();
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b1);
    let tx = spend(&c, op, val, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, tx.clone(), NOW).expect("age 10 >= maturity 8 on the active chain");

    // Chain B from the same fork: nonblocks 2..=5, one second apart (difficulty shoots up).
    let mut parent = fork;
    let mut time = T0 + 1;
    let mut last = None;
    for h in 2..=5u64 {
        time += 1;
        let b = mine_at(&c, parent, h, time, vec![], 0);
        last = Some(c.accept_nonblock(&b, now));
        parent = b.header.hash();
    }
    assert!(matches!(last, Some(Ok(Outcome::Reorg { .. }))), "{last:?}");
    assert_eq!(c.height(), 5, "shorter, but heavier");
    sync(&mut m, &mut c);
    // Next nonblock is 6: the coinbase from height 1 is only 5 deep, maturity is 8.
    assert!(!m.contains(&tx.txid()), "the now-immature spend must be dropped");
    m.check_consistency().unwrap();
}

#[test]
fn a_lock_time_that_is_no_longer_reached_after_a_reorg_is_dropped() {
    // Same shape as above, but the coinbase stays mature: only the lock_time breaks. Left in
    // the pool, it would make every template fail its dry run and stop the miner.
    let p = Params { retarget_interval: 2, coinbase_maturity: 2, halving_interval: 1_000, target_spacing_secs: 600, ..Params::regtest() };
    let now = NOW + 1_000_000;
    let mut g = genesis::build(&p, T0, b"locktime", 0);
    assert!(g.mine());
    let mut c = Chain::new(p, &g, now).unwrap();
    let b1 = mine_at(&c, c.tip_hash(), 1, T0 + 1, vec![], 0);
    c.accept_nonblock(&b1, now).unwrap();
    let fork = c.tip_hash();
    let mut time = T0 + 1;
    for h in 2..=10u64 {
        time += 600;
        let b = mine_at(&c, c.tip_hash(), h, time, vec![], 0);
        c.accept_nonblock(&b, now).unwrap();
    }
    c.take_events();
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b1);
    let k = key(1);
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(op, k.public())],
        outputs: vec![TxOut { value: val - 1_000 * FEE_SCALE, lock: lock(&key(2)) }],
        memo: vec![],
        lock_time: 8,
    };
    tx.sign_input(0, &k, c.params.chain_id, &[val]);
    m.accept(&c, tx.clone(), NOW).expect("final at height 11");

    let mut parent = fork;
    let mut time = T0 + 1;
    for h in 2..=5u64 {
        time += 1;
        let b = mine_at(&c, parent, h, time, vec![], 0);
        c.accept_nonblock(&b, now).unwrap();
        parent = b.header.hash();
    }
    assert_eq!(c.height(), 5, "shorter, but heavier");
    sync(&mut m, &mut c);
    assert!(!m.contains(&tx.txid()), "lock_time 8 is above the next height 6");
    m.check_consistency().unwrap();
}

// ───────────── dry run before mining ─────────────

#[test]
fn a_template_is_checked_before_any_work_is_spent_on_it() {
    let (c, b) = funded_chain(12);
    let mut m = pool(&c);
    let (op, val) = coinbase_op(&b[0]);
    let tx = spend(&c, op, val, &key(1), &key(2), 4_000, vec![]);
    m.accept(&c, tx.clone(), NOW).unwrap();
    let t = m.template_for_next();
    let height = c.height() + 1;
    let candidate = |fees: u64, txs: Vec<Transaction>| {
        let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: c.params.subsidy(height) + fees, lock: lock(&key(1)) }])];
        all.extend(txs);
        let mut nb = Nonblock {
            header: NonblockHeader { version: Nonblock::VERSION, prev: c.tip_hash(), merkle_root: [0; 32], time: T0 + height * 600, bits: c.next_bits(&c.tip_hash()).unwrap(), nonce: 0 },
            txs: all,
        };
        nb.header.merkle_root = nb.compute_merkle_root().unwrap();
        nb // deliberately NOT mined
    };
    let now = NOW + 100_000;
    let good = candidate(t.fees, t.txs.iter().map(|x| (**x).clone()).collect());
    assert_eq!(c.dry_run(&good, now), Ok(()), "a sound template passes without proof of work");
    // The same template with a greedy coinbase, or a forged signature, is caught early.
    let greedy = candidate(t.fees + 1, t.txs.iter().map(|x| (**x).clone()).collect());
    assert_eq!(c.dry_run(&greedy, now), Err(nothings_chain::chain::ChainError::CoinbaseTooRich));
    let mut forged = (*t.txs[0]).clone();
    sig_mut(&mut forged, 0)[5] ^= 1;
    assert_eq!(c.dry_run(&candidate(t.fees, vec![forged]), now), Err(nothings_chain::chain::ChainError::BadSignature));
    // A template built on a stale tip is refused.
    let mut stale = good.clone();
    stale.header.prev = [1; 32];
    assert!(c.dry_run(&stale, now).is_err());
    // And dry_run changed nothing.
    assert_eq!(c.height(), 12);
}

// ───────────── scale (manual) ─────────────

/// `cargo test --release --test mempool scale_smoke -- --ignored --nocapture`
#[test]
#[ignore]
fn scale_smoke() {
    use std::time::Instant;
    let n_parents: usize = std::env::var("PARENTS").ok().and_then(|v| v.parse().ok()).unwrap_or(25);
    let (mut c, b) = funded_chain(n_parents as u64 + 10);
    // Fan-out transactions: each turns one coinbase into 1800 outputs.
    let mut fan = Vec::new();
    for blk in b.iter().take(n_parents) {
        let (op, v) = coinbase_op(blk);
        let mut tx = Transaction {
            version: Transaction::VERSION,
            inputs: vec![TxIn::key(op, key(1).public())],
            outputs: (0..1_800).map(|_| TxOut { value: 2_000_000, lock: lock(&key(2)) }).collect(),
            memo: vec![],
            lock_time: 0,
        };
        tx.sign_input(0, &key(1), c.params.chain_id, &[v]);
        fan.push(tx);
    }
    let now = NOW + 100_000;
    for chunk in fan.chunks(8) {
        let h = c.height() + 1;
        let nb = mine_on(&c, c.tip_hash(), h, 0, chunk.to_vec(), chunk.iter().map(|t| 5_360_813_009 - t.outputs.iter().map(|o| o.value).sum::<u64>()).sum());
        c.accept_nonblock(&nb, now).unwrap();
    }
    c.take_events();
    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_bytes = usize::MAX / 2;
    let mut m = Mempool::new(cfg);
    let t = Instant::now();
    let mut count = 0usize;
    for (i, tx) in fan.iter().enumerate() {
        for vout in 0..1_800u32 {
            let fee = 200 + ((i as u64 * 1_800 + u64::from(vout)) % 997) * 7;
            let child = spend(&c, OutPoint { txid: tx.txid(), vout }, 2_000_000, &key(2), &key(3), fee, vec![]);
            m.accept(&c, child, NOW).unwrap();
            count += 1;
        }
    }
    eprintln!("accepted {count} transactions in {:?} ({} MB)", t.elapsed(), m.bytes() / 1_000_000);
    let t = Instant::now();
    let rate = m.estimate_fee_rate(1);
    eprintln!("estimate_fee_rate: {:?} (rate {rate})", t.elapsed());
    let t = Instant::now();
    let tpl = m.template_for_next();
    eprintln!("template: {} txs, {} KB in {:?}", tpl.txs.len(), tpl.bytes / 1_000, t.elapsed());
    // Shrink the budget so every further accept must evict.
    let mut small = MempoolConfig::for_params(&c.params);
    small.max_bytes = m.bytes();
    let mut full = Mempool::new(small);
    for tx in fan.iter().take(5) {
        for vout in 0..1_800u32 {
            let child = spend(&c, OutPoint { txid: tx.txid(), vout }, 2_000_000, &key(2), &key(3), 300, vec![]);
            full.accept(&c, child, NOW).unwrap();
        }
    }
    let t = Instant::now();
    let mut evicting = 0;
    for vout in 0..1_000u32 {
        let child = spend(&c, OutPoint { txid: fan[10].txid(), vout }, 2_000_000, &key(2), &key(3), 9_000, vec![]);
        if full.accept(&c, child, NOW).is_ok() {
            evicting += 1;
        }
    }
    eprintln!("1000 accepts into a full pool ({evicting} ok): {:?}", t.elapsed());
    m.check_consistency().unwrap();
}

// ───────────── packages: descendant-score eviction, parent + child admission ─────────────

#[test]
fn eviction_keeps_a_cheap_parent_whose_child_pays_for_it() {
    let (c, b) = funded_chain(12);
    let (op0, val0) = coinbase_op(&b[0]);
    let parent = spend(&c, op0, val0, &key(1), &key(2), 200, vec![]); // ~1.1 per byte on its own
    let one = size(&parent) as usize;
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);
    let (op1, val1) = coinbase_op(&b[1]);
    let middling = spend(&c, op1, val1, &key(1), &key(2), 10_000, vec![]); // ~55 per byte
    let (op2, val2) = coinbase_op(&b[2]);
    let newcomer = spend(&c, op2, val2, &key(1), &key(2), 30_000, vec![]); // ~160 per byte

    let mut cfg = MempoolConfig::for_params(&c.params);
    cfg.max_bytes = one * 3 + 10; // three fit; a fourth forces one eviction
    let mut m = Mempool::new(cfg);
    for tx in [&parent, &child, &middling] {
        m.accept(&c, tx.clone(), NOW).unwrap();
    }
    m.accept(&c, newcomer.clone(), NOW).unwrap();
    assert!(m.contains(&parent.txid()) && m.contains(&child.txid()), "the parent+child package (~137/byte) outranks the middling one");
    assert!(!m.contains(&middling.txid()), "the unrelated mid-priced transaction is the one that goes");
    m.check_consistency().unwrap();
}

#[test]
fn a_parent_below_the_floor_enters_together_with_a_child_that_pays_for_both() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1, vec![]); // below the floor (~40 for its size)
    let child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);

    let mut m = pool(&c);
    assert!(matches!(m.accept(&c, parent.clone(), NOW), Err(MempoolError::FeeTooLow { .. })));
    assert_eq!(m.accept(&c, child.clone(), NOW), Err(MempoolError::MissingInput), "alone, the child has nothing to spend");
    let added = m.accept_package(&c, vec![parent.clone(), child.clone()], NOW).unwrap();
    assert_eq!(added.len(), 2);
    assert!(m.contains(&parent.txid()) && m.contains(&child.txid()));
    m.check_consistency().unwrap();
    // And a template takes them as one, parent first.
    let t = m.template_for_next();
    let ids: Vec<Hash256> = t.txs.iter().map(|x| x.txid()).collect();
    assert_eq!(ids, vec![parent.txid(), child.txid()]);
}

#[test]
fn a_package_that_does_not_pay_enough_or_is_malformed_leaves_nothing_behind() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1, vec![]);
    let weak_child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 1, vec![]);
    let mut m = pool(&c);
    // 48 paid for ~7.9 kB: the package as a whole is under the floor.
    assert!(matches!(m.accept_package(&c, vec![parent.clone(), weak_child.clone()], NOW), Err(MempoolError::PackageFeeTooLow { .. })));
    assert!(m.is_empty(), "nothing from a refused package stays");
    m.check_consistency().unwrap();
    // Children before parents: refused outright.
    let rich_child = spend(&c, OutPoint { txid: parent.txid(), vout: 0 }, parent.outputs[0].value, &key(2), &key(3), 50_000, vec![]);
    assert_eq!(m.accept_package(&c, vec![rich_child.clone(), parent.clone()], NOW), Err(MempoolError::PackageNotSorted));
    assert_eq!(m.accept_package(&c, vec![], NOW), Err(MempoolError::PackageTooLarge));
    assert_eq!(m.accept_package(&c, vec![parent.clone(); 26], NOW), Err(MempoolError::PackageTooLarge));
    // A package may not smuggle in a replacement.
    let (opx, valx) = coinbase_op(&b[1]);
    let first = spend(&c, opx, valx, &key(1), &key(2), 1_000, vec![]);
    m.accept(&c, first.clone(), NOW).unwrap();
    let rival = spend(&c, opx, valx, &key(1), &key(4), 9_000, vec![]);
    assert!(matches!(m.accept_package(&c, vec![rival], NOW), Err(MempoolError::Conflict(_))));
    assert!(m.contains(&first.txid()));
    m.check_consistency().unwrap();
}

#[test]
fn a_below_floor_parent_does_not_outlive_the_child_that_justified_it() {
    let (c, b) = funded_chain(12);
    let (op, val) = coinbase_op(&b[0]);
    let (extra_op, extra_val) = coinbase_op(&b[1]);
    let parent = spend(&c, op, val, &key(1), &key(2), 1, vec![]); // below the floor
    // The child spends the parent's output AND a separate coin of its own.
    let mut child = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: parent.txid(), vout: 0 }, key(2).public()), TxIn::key(extra_op, key(1).public())],
        outputs: vec![TxOut { value: parent.outputs[0].value + extra_val - 50_000, lock: lock(&key(3)) }],
        memo: vec![],
        lock_time: 0,
    };
    let amounts = [parent.outputs[0].value, extra_val];
    child.sign_input(0, &key(2), c.params.chain_id, &amounts);
    child.sign_input(1, &key(1), c.params.chain_id, &amounts);
    let mut m = pool(&c);
    m.accept_package(&c, vec![parent.clone(), child.clone()], NOW).unwrap();
    assert_eq!(m.len(), 2);

    // A richer transaction that conflicts with the child through its own coin replaces it...
    let rival = spend(&c, extra_op, extra_val, &key(1), &key(5), 90_000, vec![]);
    let acc = m.accept(&c, rival.clone(), NOW).unwrap();
    assert_eq!(acc.replaced, vec![child.txid()]);
    // ...and the parent, which only the child justified, goes with it.
    assert!(!m.contains(&parent.txid()), "a below-floor parent with no child must not linger");
    assert_eq!(m.len(), 1);
    m.check_consistency().unwrap();
}
