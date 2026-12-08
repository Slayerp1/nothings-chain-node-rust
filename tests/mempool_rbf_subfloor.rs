//! Regression (found in the 2026-12 audit): a replacement that spends a below-floor
//! package parent used to get that parent dropped under it, because the orphan sweep
//! ran before the newcomer was linked as its child. The newcomer was left with a
//! dangling parent and the miner's template panicked, taking the node down.
mod common;
use common::{key, lock};
use nothings_chain::chain::Chain;
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{Mempool, MempoolConfig};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn mine_on(c: &Chain, parent: Hash256, height: u64) -> Nonblock {
    let p = &c.params;
    let all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height), lock: lock(&key(1)) }])];
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

fn funded_chain(n: u64) -> (Chain, Vec<Nonblock>) {
    let p = Params { halving_interval: 1_000, ..Params::regtest() };
    let mut g = genesis::build(&p, T0, b"audit", 0);
    assert!(g.mine());
    let mut c = Chain::new(p, &g, NOW + 100_000).unwrap();
    let mut blocks = Vec::new();
    for h in 1..=n {
        let b = mine_on(&c, c.tip_hash(), h);
        c.accept_nonblock(&b, NOW + 100_000).unwrap();
        blocks.push(b);
    }
    c.take_events();
    (c, blocks)
}

#[test]
fn replacing_the_child_of_a_subfloor_parent_keeps_the_parent() {
    let (c, b) = funded_chain(12);
    let id = c.params.chain_id;
    let (op, val) = (OutPoint { txid: b[0].txs[0].txid(), vout: 0 }, b[0].txs[0].outputs[0].value);
    let (eop, eval) = (OutPoint { txid: b[1].txs[0].txid(), vout: 0 }, b[1].txs[0].outputs[0].value);

    // Parent: zero fee (below the floor), two outputs.
    let half = val / 2;
    let mut parent = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(op, key(1).public())],
        outputs: vec![TxOut { value: half, lock: lock(&key(2)) }, TxOut { value: val - half, lock: lock(&key(2)) }],
        memo: vec![],
        lock_time: 0,
    };
    parent.sign_input(0, &key(1), id, &[val]);
    // Child: spends parent:0 and an extra coin, pays for both.
    let mut child = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: parent.txid(), vout: 0 }, key(2).public()), TxIn::key(eop, key(1).public())],
        outputs: vec![TxOut { value: half + eval - 100_000, lock: lock(&key(3)) }],
        memo: vec![],
        lock_time: 0,
    };
    let amts = [half, eval];
    child.sign_input(0, &key(2), id, &amts);
    child.sign_input(1, &key(1), id, &amts);

    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    m.accept_package(&c, vec![parent.clone(), child.clone()], NOW).unwrap();
    m.check_consistency().unwrap();

    // Replacement: spends the extra coin (conflicts with the child) AND parent:1.
    let mut rival = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(eop, key(1).public()), TxIn::key(OutPoint { txid: parent.txid(), vout: 1 }, key(2).public())],
        outputs: vec![TxOut { value: eval + (val - half) - 1_000_000, lock: lock(&key(4)) }],
        memo: vec![],
        lock_time: 0,
    };
    let amts = [eval, val - half];
    rival.sign_input(0, &key(1), id, &amts);
    rival.sign_input(1, &key(2), id, &amts);
    let acc = m.accept(&c, rival.clone(), NOW).expect("replacement accepted");
    assert_eq!(acc.replaced, vec![child.txid()]);

    // The parent stays: the replacement now pays for it.
    assert!(m.contains(&parent.txid()), "the below-floor parent must stay for the child that pays for it");
    assert!(m.contains(&rival.txid()));
    m.check_consistency().unwrap();

    // The template holds both, parent first, and builds without a panic.
    let t = m.template_for_next();
    let ids: Vec<Hash256> = t.txs.iter().map(|t| t.txid()).collect();
    let (pi, ri) = (ids.iter().position(|h| *h == parent.txid()), ids.iter().position(|h| *h == rival.txid()));
    assert!(pi.is_some() && ri.is_some() && pi < ri, "parent before child in the template: {ids:?}");
}

/// A zero-fee parent and the child that pays for it.
fn cpfp_pair(c: &Chain, b: &[Nonblock]) -> (Transaction, Transaction) {
    let id = c.params.chain_id;
    let (op, val) = (OutPoint { txid: b[0].txs[0].txid(), vout: 0 }, b[0].txs[0].outputs[0].value);
    let mut parent = Transaction { version: Transaction::VERSION, inputs: vec![TxIn::key(op, key(1).public())], outputs: vec![TxOut { value: val, lock: lock(&key(2)) }], memo: vec![], lock_time: 0 };
    parent.sign_input(0, &key(1), id, &[val]);
    let mut child = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: parent.txid(), vout: 0 }, key(2).public())],
        outputs: vec![TxOut { value: val - 2_000_000, lock: lock(&key(3)) }],
        memo: vec![],
        lock_time: 0,
    };
    child.sign_input(0, &key(2), id, &[val]);
    (parent, child)
}

#[test]
fn a_child_pays_for_parent_pair_survives_a_restart() {
    let (c, b) = funded_chain(12);
    let (parent, child) = cpfp_pair(&c, &b);
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    m.accept_package(&c, vec![parent.clone(), child.clone()], NOW).unwrap();
    let dir = std::env::temp_dir().join(format!("nothings-cpfp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mempool.dat");
    m.save(&path).unwrap();
    let mut again = Mempool::new(MempoolConfig::for_params(&c.params));
    assert_eq!(again.load(&path, &c, NOW).unwrap(), 2, "both the parent and the child come back");
    assert!(again.contains(&parent.txid()) && again.contains(&child.txid()));
    again.check_consistency().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_package_member_below_the_floor_needs_a_child() {
    let (c, b) = funded_chain(12);
    let id = c.params.chain_id;
    // A rich parent and a zero-fee child: the package pays enough in total, but the
    // child would stay in the pool unpaid for.
    let (op, val) = (OutPoint { txid: b[0].txs[0].txid(), vout: 0 }, b[0].txs[0].outputs[0].value);
    let mut parent =
        Transaction { version: Transaction::VERSION, inputs: vec![TxIn::key(op, key(1).public())], outputs: vec![TxOut { value: val - 5_000_000, lock: lock(&key(2)) }], memo: vec![], lock_time: 0 };
    parent.sign_input(0, &key(1), id, &[val]);
    let mut child = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: parent.txid(), vout: 0 }, key(2).public())],
        outputs: vec![TxOut { value: val - 5_000_000, lock: lock(&key(3)) }],
        memo: vec![],
        lock_time: 0,
    };
    child.sign_input(0, &key(2), id, &[val - 5_000_000]);
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    assert!(m.accept_package(&c, vec![parent, child], NOW).is_err());
    assert!(m.is_empty(), "nothing of a refused package stays");
}
