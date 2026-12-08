mod common;
use common::{key, lock};
use nothings_chain::chain::{Chain, ChainError, Outcome};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

/// Build and mine a nonblock on top of `parent`. `salt` makes sibling nonblocks differ.
fn mk(c: &Chain, parent: Hash256, height: u64, salt: u64, txs: Vec<Transaction>, extra: u64) -> Nonblock {
    let p = &c.params;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + extra, lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

fn setup() -> Chain {
    let p = Params::regtest();
    let mut g = genesis::build(&p, T0, b"reorg tests", 0);
    assert!(g.mine());
    Chain::new(p, &g, NOW).unwrap()
}

/// Extend from `parent` with `n` empty nonblocks; returns their hashes.
fn grow(c: &mut Chain, mut parent: Hash256, mut height: u64, n: u64, salt: u64) -> Vec<(Hash256, Nonblock)> {
    let mut out = Vec::new();
    for _ in 0..n {
        height += 1;
        let b = mk(c, parent, height, salt, vec![], 0);
        c.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
        out.push((parent, b));
    }
    out
}

fn spend_cb(c: &Chain, cb_nonblock: &Nonblock, pay: u64) -> Transaction {
    let k = key(1);
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb_nonblock.txs[0].txid(), vout: 0 }, k.public())],
        outputs: vec![TxOut { value: pay, lock: lock(&key(2)) }],
        memo: vec![],
        lock_time: 0,
    };
    tx.sign_input(0, &k, c.params.chain_id, &[cb_nonblock.txs[0].outputs[0].value]);
    tx
}

#[test]
fn heavier_branch_wins_equal_branch_does_not() {
    let mut c = setup();
    let g = c.tip_hash();
    let a = grow(&mut c, g, 0, 3, 0); // A1..A3
    assert_eq!(c.tip_hash(), a[2].0);

    // Competing branch from genesis: equal work does not reorg.
    let b1 = mk(&c, g, 1, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&b1, NOW), Ok(Outcome::SideBranch));
    let b2 = mk(&c, b1.header.hash(), 2, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&b2, NOW), Ok(Outcome::SideBranch));
    let b3 = mk(&c, b2.header.hash(), 3, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&b3, NOW), Ok(Outcome::SideBranch));
    assert_eq!(c.tip_hash(), a[2].0, "first seen keeps the tie");

    // One more nonblock makes B heavier.
    let b4 = mk(&c, b3.header.hash(), 4, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&b4, NOW), Ok(Outcome::Reorg { disconnected: 3, connected: 4 }));
    assert_eq!(c.tip_hash(), b4.header.hash());
    assert!(!c.is_active(&a[0].0) && c.is_active(&b1.header.hash()));
    assert_eq!(c.height(), 4);

    // And back again if A grows past B.
    let a4 = mk(&c, a[2].0, 4, 0, vec![], 0);
    assert_eq!(c.accept_nonblock(&a4, NOW), Ok(Outcome::SideBranch));
    let a5 = mk(&c, a4.header.hash(), 5, 0, vec![], 0);
    assert_eq!(c.accept_nonblock(&a5, NOW), Ok(Outcome::Reorg { disconnected: 4, connected: 5 }));
    assert_eq!(c.tip_hash(), a5.header.hash());
}

#[test]
fn reorg_restores_spent_outputs_and_removes_new_ones() {
    let mut c = setup();
    let g = c.tip_hash();
    let chain = grow(&mut c, g, 0, 5, 0); // heights 1..5
    let b1 = chain[0].1.clone();
    let cb_out = OutPoint { txid: b1.txs[0].txid(), vout: 0 };
    let pay = 1_000;
    let tx = spend_cb(&c, &b1, pay);
    let spend_out = OutPoint { txid: tx.txid(), vout: 0 };

    // Branch A: nonblock 6 spends nonblock 1's coinbase.
    let a6 = mk(&c, chain[4].0, 6, 0, vec![tx], c.params.initial_reward - pay);
    assert_eq!(c.accept_nonblock(&a6, NOW), Ok(Outcome::Extended));
    assert!(c.utxo(&cb_out).is_none());
    assert!(c.utxo(&spend_out).is_some());
    let count_a = c.utxo_count();

    // Branch B from height 5: two empty nonblocks, heavier.
    let b6 = mk(&c, chain[4].0, 6, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&b6, NOW), Ok(Outcome::SideBranch));
    let b7 = mk(&c, b6.header.hash(), 7, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&b7, NOW), Ok(Outcome::Reorg { disconnected: 1, connected: 2 }));

    // Undo restored the spent coinbase output and dropped the spend's output.
    assert!(c.utxo(&cb_out).is_some(), "spent output must come back");
    assert!(c.utxo(&spend_out).is_none());
    assert_ne!(c.utxo_count(), count_a);

    // The spend can be mined again on the new chain.
    let tx = spend_cb(&c, &b1, pay);
    let b8 = mk(&c, b7.header.hash(), 8, 0, vec![tx], c.params.initial_reward - pay);
    assert_eq!(c.accept_nonblock(&b8, NOW), Ok(Outcome::Extended));
}

#[test]
fn invalid_nonblock_in_heavier_branch_rolls_back() {
    let mut c = setup();
    let g = c.tip_hash();
    let a = grow(&mut c, g, 0, 3, 0);
    let tip_before = c.tip_hash();
    let utxos_before = c.utxo_count();

    // Branch B: valid B1, B2, then a nonblock whose coinbase pays too much.
    let b1 = mk(&c, g, 1, 5, vec![], 0);
    assert_eq!(c.accept_nonblock(&b1, NOW), Ok(Outcome::SideBranch));
    let b2 = mk(&c, b1.header.hash(), 2, 5, vec![], 0);
    assert_eq!(c.accept_nonblock(&b2, NOW), Ok(Outcome::SideBranch));
    let b3_bad = mk(&c, b2.header.hash(), 3, 5, vec![], 1); // claims 1 extra unit
    assert_eq!(c.accept_nonblock(&b3_bad, NOW), Ok(Outcome::SideBranch)); // equal work
    let b4 = mk(&c, b3_bad.header.hash(), 4, 5, vec![], 0);
    // b4 makes the branch heavier, forcing validation of the bad nonblock.
    assert_eq!(c.accept_nonblock(&b4, NOW), Err(ChainError::CoinbaseTooRich));

    assert_eq!(c.tip_hash(), tip_before, "rolled back to the old chain");
    assert_eq!(c.utxo_count(), utxos_before);
    assert!(c.is_active(&a[2].0));
    assert_eq!(c.accept_nonblock(&b3_bad, NOW), Err(ChainError::KnownInvalid));
    assert_eq!(c.accept_nonblock(&b4, NOW), Err(ChainError::KnownInvalid));
    let b5 = mk(&c, b4.header.hash(), 5, 5, vec![], 0);
    assert_eq!(c.accept_nonblock(&b5, NOW), Err(ChainError::InvalidParent));
}

#[test]
fn orphan_and_duplicate_nonblocks() {
    let mut c = setup();
    let g = c.tip_hash();
    let a = grow(&mut c, g, 0, 1, 0);
    assert_eq!(c.accept_nonblock(&a[0].1, NOW), Ok(Outcome::AlreadyKnown));
    let mut orphan = a[0].1.clone();
    orphan.header.prev = [3; 32];
    assert!(orphan.mine());
    assert_eq!(c.accept_nonblock(&orphan, NOW), Err(ChainError::Orphan));
    assert_eq!(c.nonblock_count(), 2);
}

#[test]
fn retarget_applies_on_a_side_branch() {
    // The side branch crosses a retarget boundary (height 10): its required
    // bits must be computed from that branch's own history.
    let mut c = setup();
    let g = c.tip_hash();
    let a = grow(&mut c, g, 0, 9, 0); // active to height 9
    let mut parent = g;
    for h in 1..=9 {
        let b = mk(&c, parent, h, 3, vec![], 0);
        let r = c.accept_nonblock(&b, NOW).unwrap();
        assert_eq!(r, Outcome::SideBranch);
        parent = b.header.hash();
    }
    let b10 = mk(&c, parent, 10, 3, vec![], 0);
    assert_eq!(c.accept_nonblock(&b10, NOW), Ok(Outcome::Reorg { disconnected: 9, connected: 10 }));
    assert_ne!(a[8].0, c.tip_hash());
}

// ───────────── anti-DoS: weak branches and headers-first checks ─────────────

#[test]
fn a_weak_branch_far_below_the_tip_is_not_stored_unless_vouched_for() {
    // Forking from genesis at the old easy difficulty is cheap: such nonblocks would fill
    // the disk of every node. Far below the tip (more than 144 nonblocks of work) they are
    // refused before any other check, and nothing is written.
    let mut c = setup();
    let g = c.tip_hash();
    grow(&mut c, g, 0, 150, 0);
    let count = c.nonblock_count();
    let weak = mk(&c, g, 1, 7, vec![], 0);
    assert_eq!(c.accept_nonblock(&weak, NOW), Err(ChainError::LowWork));
    assert_eq!(c.nonblock_count(), count, "nothing stored");
    assert!(!c.is_invalid(&weak.header.hash()), "weak is not invalid: it may be wanted later");

    // A chain of headers with enough work vouches for it: then it is stored as usual.
    c.approve([weak.header.hash()]);
    assert_eq!(c.accept_nonblock(&weak, NOW), Ok(Outcome::SideBranch));
    assert_eq!(c.nonblock_count(), count + 1);

    // A branch close to the tip needs no voucher.
    let near = c.hash_at(c.height() - 3).unwrap();
    let side = mk(&c, near, c.height() - 2, 9, vec![], 0);
    assert_eq!(c.accept_nonblock(&side, NOW), Ok(Outcome::SideBranch));
}

#[test]
fn headers_are_checked_in_context_before_any_body_is_fetched() {
    // A second chain from the same genesis plays the peer: its headers are new to `c`.
    let c = setup();
    let mut peer = setup();
    let g = c.tip_hash();
    let theirs: Vec<NonblockHeader> = grow(&mut peer, g, 0, 12, 5).into_iter().map(|(_, b)| b.header).collect();

    // Two runs, the second building on the first (past a retarget boundary at 10) through `seen`.
    let mut seen = std::collections::HashMap::new();
    let first = c.check_headers(&theirs[..6], &mut seen, NOW).unwrap();
    let second = c.check_headers(&theirs[6..], &mut seen, NOW).unwrap();
    assert_eq!(first.len() + second.len(), 12);
    assert_eq!(second.last().unwrap().1.height, 12);
    assert_eq!(second.last().unwrap().1.work, peer.tip_work(), "claimed work adds up");

    // Wrong bits (the easy-target trick) fail even with a valid hash for those bits.
    let mut bad = theirs[0].clone();
    bad.bits = 0x2100_ffff;
    assert!(c.check_headers(&[bad], &mut std::collections::HashMap::new(), NOW).is_err());
    let mut wrong = theirs[0].clone();
    wrong.bits = 0x1f00_ffff; // harder than required: still not the required bits
    while !wrong.pow_valid() {
        wrong.nonce += 1;
    }
    assert_eq!(c.check_headers(&[wrong], &mut std::collections::HashMap::new(), NOW), Err(ChainError::BadBits));

    // A run that does not link up is refused.
    assert_eq!(c.check_headers(&[theirs[0].clone(), theirs[2].clone()], &mut std::collections::HashMap::new(), NOW), Err(ChainError::Orphan));
}

#[test]
fn an_outdated_nonblock_version_is_refused() {
    let mut c = setup();
    let g = c.tip_hash();
    let mut b = mk(&c, g, 1, 0, vec![], 0);
    b.header.version = 0;
    assert!(b.mine());
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::BadVersion));
}
