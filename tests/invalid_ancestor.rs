//! Regression (found in the 2026-12 audit): marking a nonblock invalid used to reach
//! only the branch being activated. A sibling sub-branch below the invalid nonblock
//! still accepted children, and each time it became the heaviest the node ran a full
//! reorganisation to find the same ancestor invalid again.
mod common;
use common::{key, lock};
use nothings_chain::chain::{Chain, ChainError, Outcome};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::tx::{Transaction, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn mk(c: &Chain, parent: Hash256, height: u64, salt: u64, extra: u64) -> Nonblock {
    let p = &c.params;
    let txs = vec![Transaction::new_coinbase(height, vec![TxOut { value: p.subsidy(height) + extra, lock: lock(&key(1)) }])];
    let mut b =
        Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

#[test]
fn descendants_of_an_invalid_nonblock_are_refused_on_every_branch() {
    let p = Params::regtest();
    let mut g = genesis::build(&p, T0, b"audit", 0);
    assert!(g.mine());
    let mut c = Chain::new(p, &g, NOW).unwrap();
    let gh = c.tip_hash();
    // Main chain of 4.
    let mut parent = gh;
    for h in 1..=4 {
        let b = mk(&c, parent, h, 0, 0);
        c.accept_nonblock(&b, NOW).unwrap();
        parent = b.header.hash();
    }
    let main_tip = c.tip_hash();
    // Side: G - A(bad coinbase) - {B1, B2}, all lighter than the main chain.
    let a = mk(&c, gh, 1, 7, 1);
    assert_eq!(c.accept_nonblock(&a, NOW), Ok(Outcome::SideBranch));
    let b1 = mk(&c, a.header.hash(), 2, 1, 0);
    let b2 = mk(&c, a.header.hash(), 2, 2, 0);
    assert_eq!(c.accept_nonblock(&b1, NOW), Ok(Outcome::SideBranch));
    assert_eq!(c.accept_nonblock(&b2, NOW), Ok(Outcome::SideBranch));
    // Make B1's branch heavier: A is evaluated and found invalid.
    let mut p1 = b1.header.hash();
    let mut last = Err(ChainError::Orphan);
    for h in 3..=5 {
        let b = mk(&c, p1, h, 1, 0);
        last = c.accept_nonblock(&b, NOW);
        p1 = b.header.hash();
    }
    assert_eq!(last, Err(ChainError::CoinbaseTooRich));
    assert!(c.is_invalid(&a.header.hash()));
    assert_eq!(c.tip_hash(), main_tip);
    // B2 descends from the invalid A: nothing more is built on it, and A is never
    // evaluated again.
    let b = mk(&c, b2.header.hash(), 3, 2, 0);
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::InvalidParent));
    let mut seen = std::collections::HashMap::new();
    assert_eq!(c.check_headers(&[b.header], &mut seen, NOW).err(), Some(ChainError::InvalidParent));
    // The main chain still grows.
    let m = mk(&c, main_tip, 5, 0, 0);
    assert_eq!(c.accept_nonblock(&m, NOW), Ok(Outcome::Extended));
}
