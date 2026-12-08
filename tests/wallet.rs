//! Wallet and miner end to end on regtest. Every secret here is a throwaway.

use nothings_chain::address;
use nothings_chain::chain::UtxoEntry;
use nothings_chain::genesis;
use nothings_chain::mempool::{DEFAULT_MIN_FEE_PER_KB, Mempool, MempoolConfig};
use nothings_chain::miner::Miner;
use nothings_chain::net::node::{Node, NodeConfig};
use nothings_chain::params::{COIN, Params};
use nothings_chain::storage::PersistentChain;
use nothings_chain::tx::OutPoint;
use nothings_chain::wallet::{Wallet, WalletError, balance};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

const ZERO_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

#[test]
fn phrase_round_trips_and_rejects_bad_input() {
    // Official BIP-39 vectors: 32 zero bytes, and 32 0xff bytes.
    let w = Wallet::from_phrase(ZERO_PHRASE).unwrap();
    assert_eq!(&*w.phrase(), ZERO_PHRASE);
    let ones = format!("{} vote", "zoo ".repeat(23).trim_end());
    assert_eq!(&*Wallet::from_phrase(&ones).unwrap().phrase(), &ones);

    assert!(matches!(Wallet::from_phrase(&ZERO_PHRASE.replace("art", "zoo")), Err(WalletError::BadPhrase)), "checksum");
    let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(matches!(Wallet::from_phrase(twelve), Err(WalletError::BadPhrase)), "only 24 words");
    assert!(matches!(Wallet::from_phrase("hello world"), Err(WalletError::BadPhrase)));

    let (fresh, phrase) = Wallet::generate();
    assert_eq!(phrase.split(' ').count(), 24);
    assert_eq!(Wallet::from_phrase(&phrase).unwrap().lock(), fresh.lock());
}

/// The derivation is frozen once coins exist: this pins phrase -> address.
#[test]
fn derivation_is_pinned() {
    let w = Wallet::from_phrase(ZERO_PHRASE).unwrap();
    let a = w.address(&Params::mainnet());
    assert!(a.starts_with("Noth") && a.len() == 54, "{a}");
    assert_eq!(a, "Noth4N2s4E5vH1Gvjr2hHSkEPQy1y5tvXY8VaYLkcFdeNhi1BRB3Dg");
    assert_eq!(address::decode(&Params::mainnet(), &a).unwrap(), w.lock());
}

fn regtest() -> Params {
    Params { halving_interval: 1_000, ..Params::regtest() }
}

fn start_node(dir: &std::path::Path) -> Arc<Node> {
    let p = regtest();
    let mut g = genesis::build(&p, 1_700_000_000, b"wallet tests", 0);
    assert!(g.mine());
    let pc = PersistentChain::open(p.clone(), dir, &g, now()).unwrap();
    let cfg = NodeConfig { listen: None, clock: Arc::new(now), ..NodeConfig::default() };
    Arc::new(Node::start(cfg, pc, Mempool::new(MempoolConfig::for_params(&p))).unwrap())
}

fn wait(what: &str, f: impl Fn() -> bool) {
    let t = std::time::Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(60), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn utxos(n: &Node) -> Vec<(OutPoint, UtxoEntry)> {
    n.with_chain(|pc| pc.chain().utxo_entries().unwrap())
}

#[test]
fn mine_to_a_wallet_then_send_and_confirm() {
    let p = regtest();
    let (alice, _) = Wallet::generate();
    let (bob, _) = Wallet::generate();
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path());
    let height = |n: &Node| n.with_chain(|pc| pc.chain().height());

    let miner = Miner::start(node.clone(), alice.lock(), 2, b"test", Arc::new(now));
    wait("height 8", || height(&node) >= 8);

    // Every coinbase pays alice; the newest are immature, the oldest spendable.
    let h = height(&node);
    let none = HashSet::new();
    let b = balance(&alice.lock(), &utxos(&node), &none, h + 1, p.coinbase_maturity);
    assert!(b.spendable > 0 && b.immature > 0, "{b:?} at height {h}");
    let total = b.spendable + b.immature;
    assert!(total >= h * p.subsidy(1) && total.is_multiple_of(p.subsidy(1)), "only whole subsidies, all alice's: {total}");

    // Send 1 coin to bob.
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let (tx, fee) = alice.build_send(&p, &utxos(&node), &none, h + 1, bob.lock(), COIN, DEFAULT_MIN_FEE_PER_KB, dust, b"hi bob").unwrap();
    let size = tx.encode().len();
    assert_eq!(fee, nothings_chain::mempool::fee_for(size, DEFAULT_MIN_FEE_PER_KB), "fee is the floor for this size");
    let accepted = node.submit_tx(tx.clone()).unwrap();
    assert_eq!(accepted.fee, fee);

    // The miner includes it; bob sees the coin, alice the change.
    wait("confirmation", || utxos(&node).iter().any(|(op, _)| op.txid == tx.txid()));
    let h2 = height(&node);
    let bobs = balance(&bob.lock(), &utxos(&node), &none, h2 + 1, p.coinbase_maturity);
    assert_eq!(bobs.spendable, COIN);
    miner.stop();
    assert_eq!(node.with_mempool(|m| m.len()), 0);
    node.shutdown();
}

/// Extra addresses are derived by index (frozen like the first), and one payment can spend
/// coins that sit on several of them; change returns to the primary address.
#[test]
fn several_addresses_spend_together() {
    use nothings_chain::chain::UtxoEntry;
    use nothings_chain::tx::TxOut;
    let p = regtest();
    let w = Wallet::from_phrase(ZERO_PHRASE).unwrap().with_addresses(3);
    let locks = [w.lock_at(0), w.lock_at(1), w.lock_at(2)];
    assert_eq!(locks[0], w.lock());
    assert!(locks[0] != locks[1] && locks[1] != locks[2] && locks[0] != locks[2]);
    assert_eq!(Wallet::from_phrase(ZERO_PHRASE).unwrap().lock_at(2), locks[2]);

    let coin = |n: u8, lock| (OutPoint { txid: [n; 32], vout: 0 }, UtxoEntry { out: TxOut { value: COIN, lock }, height: 1, coinbase: false });
    let utxos = [coin(1, locks[0]), coin(2, locks[1]), coin(3, locks[2]), coin(4, w.lock_at(3))];
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let none = HashSet::new();
    let (tx, fee) = w.build_send(&p, &utxos, &none, 50, [8; 32], 2 * COIN + COIN / 2, DEFAULT_MIN_FEE_PER_KB, dust, b"").unwrap();
    assert_eq!(tx.inputs.len(), 3, "never the coin on an address that is not in use");
    assert_eq!(tx.outputs[1].lock, locks[0]);
    assert_eq!(tx.outputs[1].value, COIN / 2 - fee);
    // every input is signed by the key that owns its coin
    let amounts: Vec<u64> = tx.inputs.iter().map(|i| utxos.iter().find(|(op, _)| *op == i.prevout).unwrap().1.out.value).collect();
    for (i, input) in tx.inputs.iter().enumerate() {
        let owner = utxos.iter().find(|(op, _)| *op == input.prevout).unwrap().1.out.lock;
        assert_eq!(input.claimed_lock(), Some(owner));
        assert!(tx.verify_input(i, p.chain_id, &amounts), "input {i}");
    }
}

/// "Send all" spends every spendable coin into one output and leaves nothing behind; the
/// fee is exactly what that transaction's size costs, and the result is valid.
#[test]
fn send_all_empties_the_wallet_in_one_output() {
    use nothings_chain::tx::TxOut;
    let p = regtest();
    let w = Wallet::from_phrase(ZERO_PHRASE).unwrap().with_addresses(2);
    let coin = |n: u8, lock, coinbase, height| (OutPoint { txid: [n; 32], vout: 0 }, UtxoEntry { out: TxOut { value: COIN, lock }, height, coinbase });
    // Two spendable coins, one still maturing, one already spent by a waiting payment.
    let utxos = [coin(1, w.lock_at(0), false, 1), coin(2, w.lock_at(1), false, 1), coin(3, w.lock_at(0), true, 49), coin(4, w.lock_at(0), false, 1)];
    let busy = HashSet::from([utxos[3].0]);
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let mut pst = w.plan_send_all(&p, &utxos, &busy, 50, [8; 32], DEFAULT_MIN_FEE_PER_KB, dust, b"all of it").unwrap();
    assert_eq!(pst.tx.inputs.len(), 2, "never a maturing or reserved coin");
    assert_eq!(pst.tx.outputs.len(), 1, "no change");
    assert_eq!(pst.tx.outputs[0].lock, [8; 32]);
    w.sign_pst(&mut pst, &p);
    let size = pst.tx.encode().len();
    let fee = 2 * COIN - pst.tx.outputs[0].value;
    assert!(fee >= nothings_chain::mempool::fee_for(size, DEFAULT_MIN_FEE_PER_KB), "the fee covers the signed size: {fee} for {size} bytes");
    for i in 0..pst.tx.inputs.len() {
        assert!(pst.tx.verify_input(i, p.chain_id, &pst.amounts), "input {i}");
    }
    // Nothing to spend, or not enough to pay the fee and the dust limit.
    assert!(matches!(w.plan_send_all(&p, &[], &busy, 50, [8; 32], 10, dust, b""), Err(WalletError::Insufficient { have: 0, .. })));
    let crumbs = [(OutPoint { txid: [9; 32], vout: 0 }, UtxoEntry { out: TxOut { value: dust, lock: w.lock() }, height: 1, coinbase: false })];
    assert!(matches!(w.plan_send_all(&p, &crumbs, &busy, 50, [8; 32], 10, dust, b""), Err(WalletError::Insufficient { .. })));
}

#[test]
fn spending_errors_are_plain() {
    let p = regtest();
    let (alice, _) = Wallet::generate();
    let (bob, _) = Wallet::generate();
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let none = HashSet::new();
    let e = alice.build_send(&p, &[], &none, 10, bob.lock(), COIN, 10, dust, b"").unwrap_err();
    assert!(matches!(e, WalletError::Insufficient { have: 0, .. }));
    assert_eq!(alice.build_send(&p, &[], &none, 10, bob.lock(), 0, 10, dust, b"").unwrap_err(), WalletError::ZeroAmount);
    assert_eq!(alice.build_send(&p, &[], &none, 10, bob.lock(), dust - 1, 10, dust, b"").unwrap_err(), WalletError::Dust(dust));
    let long = vec![0u8; nothings_chain::tx::MAX_MEMO_BYTES + 1];
    assert_eq!(alice.build_send(&p, &[], &none, 10, bob.lock(), COIN, 10, dust, &long).unwrap_err(), WalletError::MemoTooLong);
}

#[test]
fn the_fast_search_agrees_with_the_consensus_check() {
    use nothings_chain::miner::Searcher;
    use nothings_chain::nonblock::NonblockHeader;
    for bits in [0x207f_ffff, 0x2000_ffff, 0x1f00_ffff, 0x1d00_ffff] {
        let h = NonblockHeader { version: 1, prev: [7; 32], merkle_root: [9; 32], time: 123_456, bits, nonce: 0 };
        let s = Searcher::new(&h).unwrap();
        let mut hits = 0;
        for nonce in 0..40_000u32 {
            let mut x = h.clone();
            x.nonce = nonce;
            assert_eq!(s.check(nonce), x.pow_valid(), "bits {bits:#x} nonce {nonce}");
            hits += x.pow_valid() as u32;
        }
        eprintln!("bits {bits:#x}: {hits} hits in 40000");
    }
}
