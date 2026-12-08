mod common;
use common::{Keypair, key, lock, set_pubkey, sig_mut};
use nothings_chain::chain::{Chain, ChainError};
use nothings_chain::genesis;
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn make_nonblock(chain: Option<&Chain>, p: &Params, height: u64, time: u64, mut txs: Vec<Transaction>, extra_fee: u64) -> Nonblock {
    let reward = p.subsidy(height) + extra_fee;
    txs.insert(0, Transaction::new_coinbase(height, vec![TxOut { value: reward, lock: lock(&key(1)) }]));
    let (prev, bits) = match chain {
        Some(c) => (c.tip_hash(), c.next_bits(&c.tip_hash()).unwrap()),
        None => ([0; 32], p.pow_limit_bits),
    };
    let mut b = Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev, merkle_root: [0; 32], time, bits, nonce: 0 }, txs };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

fn new_chain() -> (Chain, Params, Nonblock) {
    let p = Params::regtest();
    let g = genesis::build(&p, T0, b"test genesis", 0);
    let mut g = g;
    assert!(g.mine());
    (Chain::new(p.clone(), &g, NOW).unwrap(), p, g)
}

/// Connect `n` empty nonblocks, returning them.
fn extend(c: &mut Chain, p: &Params, n: u64) -> Vec<Nonblock> {
    (0..n)
        .map(|_| {
            let h = c.height() + 1;
            let b = make_nonblock(Some(c), p, h, T0 + h * 600, vec![], 0);
            c.accept_nonblock(&b, NOW).unwrap();
            b
        })
        .collect()
}

fn spend(p: &Params, cb_nonblock: &Nonblock, pay: u64, to: &Keypair) -> Transaction {
    let k = key(1);
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb_nonblock.txs[0].txid(), vout: 0 }, k.public())],
        outputs: vec![TxOut { value: pay, lock: lock(to) }],
        memo: b"gm".to_vec(),
        lock_time: 0,
    };
    tx.sign_input(0, &k, p.chain_id, &[cb_nonblock.txs[0].outputs[0].value]);
    tx
}

#[test]
fn builds_a_chain_across_retarget_and_halving() {
    let (mut c, p, _) = new_chain();
    extend(&mut c, &p, 45);
    assert_eq!(c.height(), 45);
}

#[test]
fn genesis_output_is_unspendable() {
    let (mut c, p, g) = new_chain();
    assert_eq!(c.utxo_count(), 0);
    let b1 = extend(&mut c, &p, p.coinbase_maturity)[0].clone();
    let _ = b1;
    // try to spend the genesis coinbase (signature irrelevant: input is absent)
    let tx = spend(&p, &g, 1_000, &key(2));
    let h = c.height() + 1;
    let blk = make_nonblock(Some(&c), &p, h, T0 + h * 600, vec![tx], p.initial_reward - 1_000);
    assert_eq!(c.accept_nonblock(&blk, NOW), Err(ChainError::MissingInput));
}

#[test]
fn coinbase_maturity_enforced_then_spend_works() {
    let (mut c, p, _) = new_chain();
    let b1 = extend(&mut c, &p, 1).remove(0); // coinbase at height 1
    let tx = spend(&p, &b1, 1_000, &key(2));
    let fee = p.initial_reward - 1_000;

    // too early: heights 2..=5 are all younger than maturity (5)
    let early = make_nonblock(Some(&c), &p, 2, T0 + 1200, vec![tx.clone()], fee);
    assert_eq!(c.accept_nonblock(&early, NOW), Err(ChainError::Immature));

    extend(&mut c, &p, p.coinbase_maturity - 1); // up to height 5
    let h = c.height() + 1; // 6: age 5 == maturity
    let ok = make_nonblock(Some(&c), &p, h, T0 + h * 600, vec![tx], fee);
    c.accept_nonblock(&ok, NOW).unwrap();
    assert!(c.utxo(&OutPoint { txid: b1.txs[0].txid(), vout: 0 }).is_none());
}

#[test]
fn rejects_double_spend_overpaying_coinbase_bad_sig_wrong_lock() {
    let (mut c, p, _) = new_chain();
    let b1 = extend(&mut c, &p, p.coinbase_maturity).remove(0);
    let h = c.height() + 1;
    let t = T0 + h * 600;
    let tx = spend(&p, &b1, 1_000, &key(2));
    let fee = p.initial_reward - 1_000;

    let greedy = make_nonblock(Some(&c), &p, h, t, vec![tx.clone()], fee + 1);
    assert_eq!(c.accept_nonblock(&greedy, NOW), Err(ChainError::CoinbaseTooRich));

    let tx2 = spend(&p, &b1, 2_000, &key(3));
    let dbl = make_nonblock(Some(&c), &p, h, t, vec![tx.clone(), tx2], 0);
    assert_eq!(c.accept_nonblock(&dbl, NOW), Err(ChainError::MissingInput));

    let mut bad = spend(&p, &b1, 1_000, &key(2));
    bad.sign_input(0, &key(1), p.chain_id ^ 1, &[b1.txs[0].outputs[0].value]);
    let b = make_nonblock(Some(&c), &p, h, t, vec![bad], fee);
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::BadSignature));

    let mut wrong = spend(&p, &b1, 1_000, &key(2));
    set_pubkey(&mut wrong, 0, key(9).public());
    wrong.sign_input(0, &key(9), p.chain_id, &[b1.txs[0].outputs[0].value]);
    let b = make_nonblock(Some(&c), &p, h, t, vec![wrong], fee);
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::WrongLock));

    assert_eq!(c.height(), p.coinbase_maturity); // failed nonblocks changed nothing
}

#[test]
fn timestamp_rules() {
    let (mut c, p, _) = new_chain();
    let old = make_nonblock(Some(&c), &p, 1, T0, vec![], 0);
    assert_eq!(c.accept_nonblock(&old, NOW), Err(ChainError::TimeTooOld));
    let future = make_nonblock(Some(&c), &p, 1, NOW + p.max_future_secs + 1, vec![], 0);
    assert_eq!(c.accept_nonblock(&future, NOW), Err(ChainError::TimeTooNew));
}

#[test]
fn wrong_difficulty_and_unlinked_nonblocks_rejected() {
    let (mut c, p, _) = new_chain();
    let mut b = make_nonblock(Some(&c), &p, 1, T0 + 600, vec![], 0);
    b.header.prev = [5; 32];
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::Orphan));
    let mut b = make_nonblock(Some(&c), &p, 1, T0 + 600, vec![], 0);
    b.header.bits = 0x2000_ffff;
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::BadBits));
}

#[test]
fn memo_travels_in_a_nonblock_and_roundtrips() {
    let (mut c, p, _) = new_chain();
    let b1 = extend(&mut c, &p, p.coinbase_maturity).remove(0);
    let tx = spend(&p, &b1, 1_000, &key(2));
    let blk = make_nonblock(Some(&c), &p, c.height() + 1, T0 + (c.height() + 1) * 600, vec![tx], p.initial_reward - 1_000);
    let decoded = Nonblock::decode(&blk.encode()).unwrap();
    assert_eq!(decoded, blk);
    assert_eq!(decoded.txs[1].memo, b"gm");
    c.accept_nonblock(&blk, NOW).unwrap();
}

#[test]
fn oversized_nonblock_rejected() {
    let (mut c, p, _) = new_chain();
    let mut p2 = p.clone();
    p2.max_nonblock_bytes = 200;
    c.params = p2;
    let b = make_nonblock(Some(&c), &p, 1, T0 + 600, vec![], 0);
    assert_eq!(c.accept_nonblock(&b, NOW), Err(ChainError::TooLarge));
}

#[test]
fn chain_keeps_going_after_the_last_subsidy() {
    // regtest halves every 20 nonblocks: the subsidy is 0 from height 660 on.
    let (mut c, p, _) = new_chain();
    let now = T0 + 800 * 600;
    for h in 1..=700u64 {
        let b = make_nonblock(Some(&c), &p, h, T0 + h * 600, vec![], 0);
        c.accept_nonblock(&b, now).unwrap();
    }
    assert_eq!(p.subsidy(700), 0);
    assert_eq!(c.height(), 700);
    // Total issued matches the schedule: no coin appears out of thin air.
    let minted: u64 = c.utxo_entries().unwrap().iter().map(|(_, e)| e.out.value).sum();
    let expected: u64 = (1..=700u64).map(|h| p.subsidy(h)).sum();
    assert_eq!(minted, expected);
}

#[test]
fn half_a_signature_or_a_swapped_ml_dsa_key_never_spends() {
    let (mut c, p, _) = new_chain();
    let b1 = extend(&mut c, &p, p.coinbase_maturity).remove(0);
    let h = c.height() + 1;
    let t = T0 + h * 600;
    let fee = p.initial_reward - 1_000;
    let ed = nothings_chain::keys::ED_SIG_BYTES;

    // Genuine Ed25519 half, ML-DSA half destroyed: rejected.
    let mut no_pq = spend(&p, &b1, 1_000, &key(2));
    for b in &mut sig_mut(&mut no_pq, 0)[ed..] {
        *b = 0;
    }
    let blk = make_nonblock(Some(&c), &p, h, t, vec![no_pq], fee);
    assert_eq!(c.accept_nonblock(&blk, NOW), Err(ChainError::BadSignature));

    // Genuine ML-DSA half, Ed25519 half destroyed: rejected.
    let mut no_ed = spend(&p, &b1, 1_000, &key(2));
    for b in &mut sig_mut(&mut no_ed, 0)[..ed] {
        *b = 0;
    }
    let blk = make_nonblock(Some(&c), &p, h, t, vec![no_ed], fee);
    assert_eq!(c.accept_nonblock(&blk, NOW), Err(ChainError::BadSignature));

    // The owner's Ed25519 key with someone else's ML-DSA key, and a signature that is
    // cryptographically valid for exactly that pair: the lock (which commits to both) refuses it.
    let mut swapped = spend(&p, &b1, 1_000, &key(2));
    let mut pk = key(1).public();
    pk[32..].copy_from_slice(&key(9).public()[32..]);
    set_pubkey(&mut swapped, 0, pk);
    let amounts = [b1.txs[0].outputs[0].value];
    let hash = swapped.sighash(0, p.chain_id, &amounts);
    let mut sig = key(1).sign(&hash)[..ed].to_vec();
    sig.extend_from_slice(&key(9).sign(&hash)[ed..]);
    *sig_mut(&mut swapped, 0) = sig;
    assert!(swapped.verify_input(0, p.chain_id, &amounts), "the forgery is a valid signature pair");
    let blk = make_nonblock(Some(&c), &p, h, t, vec![swapped], fee);
    assert_eq!(c.accept_nonblock(&blk, NOW), Err(ChainError::WrongLock));
    assert_eq!(c.height(), p.coinbase_maturity, "nothing was connected");
}

#[test]
fn a_nonblock_with_forty_inputs_goes_through_parallel_verification() {
    let (mut c, p, _) = new_chain();
    let blocks = extend(&mut c, &p, 40 + p.coinbase_maturity);
    let k = key(1);
    let mut total = 0u64;
    let inputs: Vec<TxIn> = blocks[..40]
        .iter()
        .map(|b| {
            total += b.txs[0].outputs[0].value;
            TxIn::key(OutPoint { txid: b.txs[0].txid(), vout: 0 }, k.public())
        })
        .collect();
    let mut tx = Transaction { version: Transaction::VERSION, inputs, outputs: vec![TxOut { value: total, lock: lock(&key(2)) }], memo: vec![], lock_time: 0 };
    let amounts: Vec<u64> = blocks[..40].iter().map(|b| b.txs[0].outputs[0].value).collect();
    for i in 0..40 {
        tx.sign_input(i, &k, p.chain_id, &amounts);
    }
    assert!(tx.encode().len() > 150_000 && tx.check().is_ok());
    let h = c.height() + 1;
    let t = T0 + h * 600;
    // One bad signature among forty is found.
    let mut bad = tx.clone();
    sig_mut(&mut bad, 27)[100] ^= 1;
    let blk = make_nonblock(Some(&c), &p, h, t, vec![bad], 0);
    assert_eq!(c.accept_nonblock(&blk, NOW), Err(ChainError::BadSignature));
    // All forty good: accepted.
    let blk = make_nonblock(Some(&c), &p, h, t, vec![tx], 0);
    c.accept_nonblock(&blk, NOW).unwrap();
    assert_eq!(c.height(), h);
}

#[test]
#[ignore = "timing: cargo test --release --test consensus verification_cost -- --ignored --nocapture"]
fn verification_cost_of_a_maximum_size_transaction() {
    let k = key(1);
    let inputs: Vec<TxIn> = (0..50).map(|n| TxIn::key(OutPoint { txid: [9; 32], vout: n }, k.public())).collect();
    let mut tx = Transaction { version: Transaction::VERSION, inputs, outputs: vec![TxOut { value: 5, lock: lock(&key(2)) }], memo: vec![], lock_time: 0 };
    let amounts = vec![10u64; 50];
    for i in 0..50 {
        tx.sign_input(i, &k, 1, &amounts);
    }
    let t = std::time::Instant::now();
    for i in 0..50 {
        assert!(tx.verify_input(i, 1, &amounts));
    }
    let one = t.elapsed();
    println!("VERIFY 50 inputs ({} bytes): {:?} total, {:?} per input; a 4 MB nonblock of ~1000 inputs ~ {:?} serial", tx.encode().len(), one, one / 50, one * 20);
}
