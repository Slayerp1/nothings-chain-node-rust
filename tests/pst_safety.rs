//! Regressions (found in the 2026-12 audit) for partially signed payments.
//!
//! 1. A co-owner of a shared address could slip one of the signer's own coins into a
//!    payment "from the contract"; the wallet signed every input it could, and the app
//!    showed only the outputs. Now a payment from someone else is signed only for the
//!    one contract it comes from (`Wallet::sign_pst_from`), and the app refuses one that
//!    spends from several of the signer's addresses or contracts (`signable_locks`).
//! 2. Amounts in a payment file that add up past u64::MAX made `Pst::fee` panic, which
//!    crashed Nothings Core when the text was opened.
//! 3. A send amount near u64::MAX made the coin planner panic instead of saying
//!    "not enough coins".

mod common;
use common::key;
use nothings_chain::chain::Chain;
use nothings_chain::chain::UtxoEntry;
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{DEFAULT_MIN_FEE_PER_KB, MempoolConfig};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::{COIN, Params};
use nothings_chain::policy::{Branch, Policy};
use nothings_chain::pst::Pst;
use nothings_chain::pst::PstError;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut, Unlock};
use nothings_chain::wallet::WalletError;
use nothings_chain::wallet::{self, Wallet};
use std::collections::HashSet;

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;
const FEE: u64 = 200_000;

fn chain() -> Chain {
    let p = Params::regtest();
    let mut g = genesis::build(&p, T0, b"audit", 0);
    assert!(g.mine());
    Chain::new(p, &g, NOW).unwrap()
}

fn mine(c: &mut Chain, txs: Vec<Transaction>) -> Nonblock {
    let height = c.height() + 1;
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: c.params.subsidy(height), lock: key(1).lock() }])];
    all.extend(txs);
    let parent = c.tip_hash();
    let mut b = Nonblock { header: NonblockHeader { version: c.next_version(), prev: parent, merkle_root: [0; 32], time: T0 + height * 600, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    c.accept_nonblock(&b, NOW).unwrap();
    b
}

/// Pay `value` from coinbase `cb` (key 1) to `to`. Returns the new coin.
fn pay(c: &mut Chain, cb: &Nonblock, to: Hash256, value: u64) -> OutPoint {
    let total = cb.txs[0].outputs[0].value;
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txs[0].txid(), vout: 0 }, key(1).public())],
        outputs: vec![TxOut { value, lock: to }, TxOut { value: total - value - FEE, lock: key(1).lock() }],
        memo: vec![],
        lock_time: 0,
    };
    assert!(tx.sign_input(0, &key(1), c.params.chain_id, &[total]));
    let op = OutPoint { txid: tx.txid(), vout: 0 };
    mine(c, vec![tx]);
    op
}

#[test]
fn a_coin_slipped_in_from_the_signers_own_wallet_is_never_signed() {
    let p = Params::regtest();
    let mut c = chain();
    let blocks: Vec<Nonblock> = (0..12).map(|_| mine(&mut c, vec![])).collect();
    let (alice, bob) = (Wallet::generate().0, Wallet::generate().0);
    let shared = Policy::new(vec![Branch::multisig(2, vec![alice.public_key(0), bob.public_key(0)])]).unwrap();
    pay(&mut c, &blocks[0], shared.lock(), COIN);
    let alice_coin = pay(&mut c, &blocks[1], alice.lock_at(0), 40 * COIN);

    // Bob lays out 0.5 coin to himself from the shared address, then adds Alice's own
    // 40-coin coin and folds it into the "change" back to the shared address.
    let utxos = c.utxos_for(&[shared.lock()]).unwrap();
    let mtp = c.median_time_past(&c.tip_hash()).unwrap();
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let mut pst = wallet::policy_send(&p, &shared, 0, None, &utxos, &HashSet::new(), c.height() + 1, mtp, bob.lock_at(0), COIN / 2, DEFAULT_MIN_FEE_PER_KB * 4, dust, b"").unwrap();
    pst.tx.inputs.push(TxIn::key(alice_coin, alice.public_key(0)));
    pst.amounts.push(40 * COIN);
    pst.tx.outputs[1].value += 40 * COIN;
    assert_eq!(bob.sign_pst_from(&mut pst, &p, &shared.lock()), 1);
    let opened = Pst::from_text(&pst.to_text()).unwrap();

    // Alice's wallet sees two things of hers in it: the app refuses to sign.
    assert_eq!(alice.signable_locks(&opened), vec![shared.lock(), alice.lock_at(0)]);
    // Signing for the contract alone leaves her own coin unsigned: nothing can be sent.
    let mut signed = opened.clone();
    assert_eq!(alice.sign_pst_from(&mut signed, &p, &shared.lock()), 1);
    assert!(matches!(&signed.tx.inputs[1].unlock, Unlock::Key { signature, .. } if signature.is_empty()));
    assert_eq!(signed.finish(p.chain_id), Err(PstError::Incomplete(1)));
    assert!(c.utxo(&alice_coin).is_some());
}

#[test]
fn a_coin_from_another_contract_of_the_signer_is_seen_too() {
    // Alice's savings she can spend alone (1 of 1), slipped into a shared payment.
    let p = Params::regtest();
    let (alice, bob) = (Wallet::generate().0, Wallet::generate().0);
    let shared = Policy::new(vec![Branch::multisig(2, vec![alice.public_key(0), bob.public_key(0)])]).unwrap();
    let savings = Policy::new(vec![Branch::multisig(1, vec![alice.public_key(0)])]).unwrap();
    let spend = |pol: &Policy, txid: u8| {
        let ps = nothings_chain::policy::PolicySpend { branch: pol.branches[0].clone(), path: pol.path(0), sigs: Vec::new(), preimage: None };
        TxIn::policy(OutPoint { txid: [txid; 32], vout: 0 }, ps)
    };
    let pst = Pst {
        tx: Transaction {
            version: Transaction::VERSION,
            inputs: vec![spend(&shared, 1), spend(&savings, 2)],
            outputs: vec![TxOut { value: 2 * COIN, lock: shared.lock() }],
            memo: vec![],
            lock_time: 0,
        },
        amounts: vec![COIN, COIN + COIN / 10],
    };
    assert_eq!(alice.signable_locks(&pst), vec![shared.lock(), savings.lock()]);
    let mut signed = pst.clone();
    assert_eq!(alice.sign_pst_from(&mut signed, &p, &shared.lock()), 1, "only the shared input");
}

#[test]
fn amounts_past_the_coin_supply_are_refused_and_never_crash() {
    let pk = key(2).public();
    let pst = Pst {
        tx: Transaction {
            version: Transaction::VERSION,
            inputs: vec![TxIn::key(OutPoint { txid: [7; 32], vout: 0 }, pk.clone()), TxIn::key(OutPoint { txid: [8; 32], vout: 0 }, pk)],
            outputs: vec![TxOut { value: 1, lock: [3; 32] }],
            memo: vec![],
            lock_time: 0,
        },
        amounts: vec![u64::MAX, 1],
    };
    assert_eq!(pst.fee(), u64::MAX, "summed without overflow");
    assert!(Pst::from_text(&pst.to_text()).is_err(), "a file stating more coins than exist is refused");
    let mut outs = pst.clone();
    outs.amounts = vec![1, 1];
    outs.tx.outputs = vec![TxOut { value: u64::MAX, lock: [3; 32] }, TxOut { value: 5, lock: [3; 32] }];
    assert_eq!(outs.fee(), 0);
    assert!(Pst::from_text(&outs.to_text()).is_err());
}

#[test]
fn a_huge_send_amount_is_not_enough_coins_not_a_crash() {
    let params = Params::regtest();
    let (w, _) = Wallet::generate();
    let utxos = vec![(OutPoint { txid: [9; 32], vout: 0 }, UtxoEntry { out: TxOut { value: COIN, lock: w.lock() }, height: 1, coinbase: false })];
    for amount in [u64::MAX - 5, nothings_chain::params::MAX_MONEY, nothings_chain::params::MAX_MONEY + 1] {
        let r = w.plan_send(&params, &utxos, &HashSet::new(), 10, [7; 32], amount, 10_000, 1_000, b"");
        assert!(matches!(r, Err(WalletError::Insufficient { .. })), "{amount}: {r:?}");
    }
}
