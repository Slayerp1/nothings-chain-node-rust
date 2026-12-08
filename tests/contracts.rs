//! Spending conditions beyond a single key, end to end through the chain and the mempool:
//! multisig, hash-time-locked contracts, absolute and relative time locks, plus the
//! network-level safety nets (checkpoints, upgrade votes, assumed-valid history) and the
//! partially signed transactions people pass around to sign a multisig payment.

mod common;
use common::{key, lock};
use nothings_chain::chain::{Chain, ChainError, DeploymentState, UtxoEntry};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{DEFAULT_MIN_FEE_PER_KB, Mempool, MempoolConfig, MempoolError};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::{COIN, Deployment, Params, VERSIONBITS_TOP};
use nothings_chain::policy::{Branch, Policy};
use nothings_chain::pst::{Pst, PstError};
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut, Unlock};
use nothings_chain::wallet::{self, Wallet, WalletError};
use std::collections::HashSet;

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;
const FEE: u64 = 200_000;

fn chain_with(p: Params) -> Chain {
    let mut g = genesis::build(&p, T0, b"contract tests", 0);
    assert!(g.mine());
    Chain::new(p, &g, NOW).unwrap()
}

/// A nonblock on `parent` at `height`; `salt` shifts its time so siblings differ.
fn block_on(c: &Chain, parent: Hash256, height: u64, salt: u64, version: u32, txs: Vec<Transaction>) -> Nonblock {
    let mut all = vec![Transaction::new_coinbase(height, vec![TxOut { value: c.params.subsidy(height), lock: lock(&key(1)) }])];
    all.extend(txs);
    let mut b = Nonblock { header: NonblockHeader { version, prev: parent, merkle_root: [0; 32], time: T0 + height * 600 + salt, bits: c.next_bits(&parent).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

fn next_block(c: &Chain, txs: Vec<Transaction>) -> Nonblock {
    block_on(c, c.tip_hash(), c.height() + 1, 0, c.next_version(), txs)
}

fn mine(c: &mut Chain, txs: Vec<Transaction>) -> Result<Nonblock, ChainError> {
    let b = next_block(c, txs);
    c.accept_nonblock(&b, NOW).map(|_| b)
}

fn mine_empty(c: &mut Chain, n: u64) -> Vec<Nonblock> {
    (0..n).map(|_| mine(c, vec![]).unwrap()).collect()
}

/// A chain whose first few coinbases (paying key 1) are spendable.
fn setup() -> (Chain, Vec<Nonblock>) {
    let mut c = chain_with(Params::regtest());
    let blocks = mine_empty(&mut c, 12);
    (c, blocks)
}

/// Pay the coinbase of `cb` to `to` (minus a fee). Returns the transaction and the new coin.
fn pay_from_coinbase(c: &Chain, cb: &Nonblock, to: Hash256) -> (Transaction, OutPoint, u64) {
    let value = cb.txs[0].outputs[0].value;
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txs[0].txid(), vout: 0 }, key(1).public())],
        outputs: vec![TxOut { value: value - FEE, lock: to }],
        memo: vec![],
        lock_time: 0,
    };
    assert!(tx.sign_input(0, &key(1), c.params.chain_id, &[value]));
    let op = OutPoint { txid: tx.txid(), vout: 0 };
    (tx, op, value - FEE)
}

/// Put the coinbase of `cb` under `policy`, in a mined nonblock.
fn fund(c: &mut Chain, cb: &Nonblock, policy: &Policy) -> (OutPoint, u64) {
    let (tx, op, value) = pay_from_coinbase(c, cb, policy.lock());
    mine(c, vec![tx]).unwrap();
    (op, value)
}

fn dust(c: &Chain) -> u64 {
    MempoolConfig::for_params(&c.params).dust_limit
}

/// Unsigned payment of `amount` from `policy` through `branch`, as of `next_height`.
fn draft(c: &Chain, policy: &Policy, branch: usize, secret: Option<[u8; 32]>, next_height: u64, amount: u64) -> Result<Pst, WalletError> {
    let utxos = c.utxos_for(&[policy.lock()]).unwrap();
    let mtp = c.median_time_past(&c.tip_hash()).unwrap();
    wallet::policy_send(&c.params, policy, branch, secret, &utxos, &HashSet::new(), next_height, mtp, lock(&key(9)), amount, DEFAULT_MIN_FEE_PER_KB, dust(c), b"")
}

fn sign(pst: &mut Pst, c: &Chain, signers: &[u8]) {
    for n in signers {
        assert!(pst.tx.sign_input(0, &key(*n), c.params.chain_id, &pst.amounts), "key {n} belongs to the branch");
    }
}

fn policy_input(tx: &mut Transaction) -> &mut nothings_chain::policy::PolicySpend {
    match &mut tx.inputs[0].unlock {
        Unlock::Policy(p) => p,
        _ => panic!("a policy input"),
    }
}

// ───────────── multisig ─────────────

#[test]
fn a_two_of_three_coin_moves_only_with_two_signatures() {
    let (mut c, b) = setup();
    let policy = Policy::new(vec![Branch::multisig(2, vec![key(2).public(), key(3).public(), key(4).public()])]).unwrap();
    let (op, value) = fund(&mut c, &b[0], &policy);
    assert_eq!(c.utxo(&op).unwrap().out.lock, policy.lock());

    let mut pst = draft(&c, &policy, 0, None, c.height() + 1, COIN).unwrap();
    assert_eq!(pst.amounts, vec![value]);
    assert_eq!(pst.tx.outputs[1].lock, policy.lock(), "change goes back to the multisig");
    assert!(!pst.tx.sign_input(0, &key(5), c.params.chain_id, &pst.amounts), "an outsider cannot sign");

    sign(&mut pst, &c, &[4]);
    assert_eq!(pst.missing(), 1);
    assert_eq!(pst.finish(c.params.chain_id), Err(PstError::Incomplete(1)));
    assert!(mine(&mut c, vec![pst.tx.clone()]).is_err(), "one signature of two is not enough");

    sign(&mut pst, &c, &[2]);
    let tx = pst.finish(c.params.chain_id).unwrap();
    mine(&mut c, vec![tx.clone()]).unwrap();
    assert!(c.utxo(&op).is_none());
    assert_eq!(c.utxo(&OutPoint { txid: tx.txid(), vout: 0 }).unwrap().out.value, COIN);
}

#[test]
fn a_branch_of_another_policy_does_not_open_the_coin() {
    let (mut c, b) = setup();
    let ours = Policy::new(vec![Branch::multisig(1, vec![key(2).public(), key(3).public()])]).unwrap();
    let theirs = Policy::new(vec![Branch::multisig(1, vec![key(2).public(), key(4).public()])]).unwrap();
    let (op, value) = fund(&mut c, &b[0], &ours);
    // Pretend the coin is under `theirs` to lay out a spend through its branch.
    let fake = [(op, UtxoEntry { out: TxOut { value, lock: theirs.lock() }, height: c.height(), coinbase: false })];
    let mtp = c.median_time_past(&c.tip_hash()).unwrap();
    let mut pst = wallet::policy_send(&c.params, &theirs, 0, None, &fake, &HashSet::new(), c.height() + 1, mtp, lock(&key(9)), COIN, DEFAULT_MIN_FEE_PER_KB, dust(&c), b"").unwrap();
    sign(&mut pst, &c, &[2]);
    assert_eq!(mine(&mut c, vec![pst.tx]).unwrap_err(), ChainError::WrongLock);
}

// ───────────── hash-time-locked contracts ─────────────

#[test]
fn an_htlc_pays_the_receiver_for_the_secret_and_the_sender_after_the_timeout() {
    let (mut c, b) = setup();
    let secret = [42u8; 32];
    let hash = Transaction::hashlock_of(&secret);

    // Claim path: receiver (key 2) with the secret.
    let timeout = (c.height() + 6) as u32;
    let htlc = Policy::htlc(hash, key(2).public(), key(3).public(), timeout).unwrap();
    fund(&mut c, &b[0], &htlc);
    let next = c.height() + 1;
    assert_eq!(draft(&c, &htlc, 0, None, next, COIN).unwrap_err(), WalletError::WrongSecret);
    assert_eq!(draft(&c, &htlc, 0, Some([7; 32]), next, COIN).unwrap_err(), WalletError::WrongSecret);
    // The refund branch is not open yet: the wallet sees no coin for it...
    assert!(matches!(draft(&c, &htlc, 1, None, next, COIN), Err(WalletError::Insufficient { .. })));
    // ...and a refund laid out anyway is refused by consensus.
    let mut early = draft(&c, &htlc, 1, None, u64::from(timeout), COIN).unwrap();
    sign(&mut early, &c, &[3]);
    assert_eq!(mine(&mut c, vec![early.tx]).unwrap_err(), ChainError::TimeLocked);

    let mut claim = draft(&c, &htlc, 0, Some(secret), next, COIN).unwrap();
    sign(&mut claim, &c, &[2]);
    // The secret is not under the signature; a wrong one swapped in must still fail.
    let mut forged = claim.tx.clone();
    policy_input(&mut forged).preimage = Some([0; 32]);
    assert_eq!(mine(&mut c, vec![forged]).unwrap_err(), ChainError::BadPreimage);
    let claim = claim.finish(c.params.chain_id).unwrap();
    mine(&mut c, vec![claim.clone()]).unwrap();
    // The sender learns the secret from the chain.
    assert_eq!(policy_input(&mut claim.clone()).preimage, Some(secret));

    // Refund path: a second contract, its timeout reached.
    let secret2 = [43u8; 32];
    let timeout2 = (c.height() + 3) as u32;
    let htlc2 = Policy::htlc(Transaction::hashlock_of(&secret2), key(2).public(), key(3).public(), timeout2).unwrap();
    fund(&mut c, &b[1], &htlc2);
    while c.height() + 1 < u64::from(timeout2) {
        mine_empty(&mut c, 1);
    }
    let mut refund = draft(&c, &htlc2, 1, None, c.height() + 1, COIN).unwrap();
    sign(&mut refund, &c, &[3]);
    let tx = refund.finish(c.params.chain_id).unwrap();
    mine(&mut c, vec![tx]).unwrap();
}

// ───────────── time locks ─────────────

#[test]
fn a_vault_opens_only_after_its_relative_delay() {
    let (mut c, b) = setup();
    let vault = Policy::new(vec![Branch::single(key(2).public()).with_older(3)]).unwrap();
    fund(&mut c, &b[0], &vault);
    let created = c.height();
    for _ in 0..2 {
        assert!(matches!(draft(&c, &vault, 0, None, c.height() + 1, COIN), Err(WalletError::Insufficient { .. })));
        let mut early = draft(&c, &vault, 0, None, created + 3, COIN).unwrap();
        sign(&mut early, &c, &[2]);
        assert_eq!(mine(&mut c, vec![early.tx]).unwrap_err(), ChainError::TimeLocked);
        mine_empty(&mut c, 1);
    }
    assert_eq!(c.height() + 1, created + 3);
    let mut pst = draft(&c, &vault, 0, None, c.height() + 1, COIN).unwrap();
    sign(&mut pst, &c, &[2]);
    let tx = pst.finish(c.params.chain_id).unwrap();
    mine(&mut c, vec![tx]).unwrap();
}

#[test]
fn an_absolute_time_lock_follows_the_median_time_past() {
    let (mut c, b) = setup();
    let after = (c.median_time_past(&c.tip_hash()).unwrap() + 3_000) as u32;
    let savings = Policy::new(vec![Branch::single(key(2).public()).with_after(after)]).unwrap();
    fund(&mut c, &b[0], &savings);
    let mut refused = 0;
    loop {
        let mtp = c.median_time_past(&c.tip_hash()).unwrap();
        let mut pst = draft(&c, &savings, 0, None, c.height() + 1, COIN)
            .or_else(|_| {
                // Not open yet for the wallet: lay it out as if it were, to ask consensus.
                let utxos = c.utxos_for(&[savings.lock()]).unwrap();
                wallet::policy_send(&c.params, &savings, 0, None, &utxos, &HashSet::new(), c.height() + 1, u64::from(after), lock(&key(9)), COIN, DEFAULT_MIN_FEE_PER_KB, dust(&c), b"")
            })
            .unwrap();
        sign(&mut pst, &c, &[2]);
        match mine(&mut c, vec![pst.tx]) {
            Ok(_) => {
                assert!(mtp >= u64::from(after), "opened before its time");
                break;
            }
            Err(e) => {
                assert_eq!(e, ChainError::TimeLocked);
                assert!(mtp < u64::from(after));
                refused += 1;
                mine_empty(&mut c, 1);
            }
        }
    }
    assert!(refused > 0);
}

#[test]
fn a_transaction_lock_time_in_seconds_waits_for_the_median_time_past() {
    let (mut c, b) = setup();
    let (mut tx, _, _) = pay_from_coinbase(&c, &b[0], lock(&key(2)));
    let mtp = c.median_time_past(&c.tip_hash()).unwrap();
    tx.lock_time = (mtp + 2_000) as u32;
    let value = b[0].txs[0].outputs[0].value;
    tx.sign_input(0, &key(1), c.params.chain_id, &[value]);
    let mut waited = 0;
    while c.median_time_past(&c.tip_hash()).unwrap() < u64::from(tx.lock_time) {
        assert_eq!(mine(&mut c, vec![tx.clone()]).unwrap_err(), ChainError::NotFinal);
        mine_empty(&mut c, 1);
        waited += 1;
    }
    assert!(waited > 0);
    mine(&mut c, vec![tx]).unwrap();
}

#[test]
fn the_mempool_holds_back_locked_coins_and_wrong_secrets() {
    let (mut c, b) = setup();
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    let vault = Policy::new(vec![Branch::single(key(2).public()).with_older(2)]).unwrap();
    fund(&mut c, &b[0], &vault);
    let mut early = draft(&c, &vault, 0, None, c.height() + 2, COIN).unwrap();
    sign(&mut early, &c, &[2]);
    assert_eq!(m.accept(&c, early.tx.clone(), NOW), Err(MempoolError::TimeLocked));

    let secret = [5u8; 32];
    let htlc = Policy::htlc(Transaction::hashlock_of(&secret), key(2).public(), key(3).public(), 10_000).unwrap();
    fund(&mut c, &b[1], &htlc);
    let mut claim = draft(&c, &htlc, 0, Some(secret), c.height() + 1, COIN).unwrap();
    sign(&mut claim, &c, &[2]);
    let mut forged = claim.tx.clone();
    policy_input(&mut forged).preimage = Some([6; 32]);
    assert_eq!(m.accept(&c, forged, NOW), Err(MempoolError::BadPreimage));
    m.accept(&c, claim.tx, NOW).unwrap();

    // One nonblock later the vault coin is two deep and the same spend gets in.
    mine_empty(&mut c, 1);
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    m.accept(&c, early.tx, NOW).unwrap();
}

// ───────────── checkpoints, upgrade votes, assumed-valid history ─────────────

#[test]
fn a_checkpoint_refuses_any_other_nonblock_at_or_below_it() {
    let mut a = chain_with(Params::regtest());
    let blocks = mine_empty(&mut a, 3);
    let p = Params { checkpoints: vec![(2, blocks[1].header.hash())], ..Params::regtest() };
    let mut c = chain_with(p);
    let g = c.tip_hash();
    // A different nonblock at the checkpoint height.
    c.accept_nonblock(&blocks[0], NOW).unwrap();
    let other = block_on(&c, blocks[0].header.hash(), 2, 7, Nonblock::VERSION, vec![]);
    assert_eq!(c.accept_nonblock(&other, NOW).unwrap_err(), ChainError::Checkpoint);
    // The real one goes in; after that no fork may start below it.
    c.accept_nonblock(&blocks[1], NOW).unwrap();
    c.accept_nonblock(&blocks[2], NOW).unwrap();
    let fork = block_on(&c, g, 1, 9, Nonblock::VERSION, vec![]);
    assert_eq!(c.accept_nonblock(&fork, NOW).unwrap_err(), ChainError::Checkpoint);
    assert_eq!(c.height(), 3);
}

#[test]
fn upgrade_votes_lock_in_activate_and_time_out() {
    let alpha = Deployment { name: "alpha", bit: 1, start: 10, timeout: 1_000, threshold: 8 };
    let beta = Deployment { name: "beta", bit: 2, start: 10, timeout: 30, threshold: 8 };
    let mut c = chain_with(Params { deployments: vec![alpha.clone(), beta.clone()], ..Params::regtest() });
    let state = |c: &Chain, d: &Deployment| c.deployment_state(d, &c.tip_hash()).unwrap();

    mine_empty(&mut c, 9);
    assert_eq!(c.next_version(), VERSIONBITS_TOP | 0b110, "both are voted on from height 10");
    assert_eq!((state(&c, &alpha), state(&c, &beta)), (DeploymentState::Started, DeploymentState::Started));
    // Height 10..19: miners vote for alpha only.
    for _ in 0..10 {
        let b = block_on(&c, c.tip_hash(), c.height() + 1, 0, VERSIONBITS_TOP | 0b10, vec![]);
        c.accept_nonblock(&b, NOW).unwrap();
    }
    assert_eq!((state(&c, &alpha), state(&c, &beta)), (DeploymentState::LockedIn, DeploymentState::Started));
    assert!(!c.deployment_active("alpha"));
    assert_eq!(c.next_version(), VERSIONBITS_TOP | 0b110, "a node votes for every rule it supports");
    // Height 20..29: miners running older software, no votes; beta times out.
    for _ in 0..10 {
        let b = block_on(&c, c.tip_hash(), c.height() + 1, 0, VERSIONBITS_TOP, vec![]);
        c.accept_nonblock(&b, NOW).unwrap();
    }
    assert_eq!((state(&c, &alpha), state(&c, &beta)), (DeploymentState::Active, DeploymentState::Failed));
    assert!(c.deployment_active("alpha") && !c.deployment_active("beta"));
    assert_eq!(c.next_version(), VERSIONBITS_TOP, "nothing left to vote on");

    // Votes for a rule this node does not know point at a newer release.
    assert_eq!(c.unknown_votes(10), 0);
    for _ in 0..3 {
        let b = block_on(&c, c.tip_hash(), c.height() + 1, 0, VERSIONBITS_TOP | (1 << 20), vec![]);
        c.accept_nonblock(&b, NOW).unwrap();
    }
    assert_eq!(c.unknown_votes(10), 3);
    // A version below 1 is never valid.
    let old = block_on(&c, c.tip_hash(), c.height() + 1, 0, 0, vec![]);
    assert_eq!(c.accept_nonblock(&old, NOW).unwrap_err(), ChainError::BadVersion);
}

#[test]
fn a_reused_vote_bit_does_not_inherit_the_old_result() {
    // `gamma` uses alpha's bit later on: its state is its own, not alpha's cached one.
    let alpha = Deployment { name: "alpha", bit: 1, start: 10, timeout: 1_000, threshold: 8 };
    let gamma = Deployment { name: "gamma", bit: 1, start: 500, timeout: 2_000, threshold: 8 };
    let mut c = chain_with(Params { deployments: vec![alpha.clone()], ..Params::regtest() });
    mine_empty(&mut c, 9);
    for _ in 0..10 {
        let b = block_on(&c, c.tip_hash(), c.height() + 1, 0, VERSIONBITS_TOP | 0b10, vec![]);
        c.accept_nonblock(&b, NOW).unwrap();
    }
    let tip = c.tip_hash();
    assert_eq!(c.deployment_state(&alpha, &tip).unwrap(), DeploymentState::LockedIn);
    assert_eq!(c.deployment_state(&gamma, &tip).unwrap(), DeploymentState::Defined);
}

#[test]
fn assumed_valid_nonblocks_skip_only_the_signature_checks() {
    let build = || {
        let (c, b) = setup();
        let (mut tx, _, _) = pay_from_coinbase(&c, &b[0], lock(&key(2)));
        common::sig_mut(&mut tx, 0)[10] ^= 1;
        let blk = next_block(&c, vec![tx]);
        (c, blk)
    };
    let (mut checked, blk) = build();
    assert_eq!(checked.accept_nonblock(&blk, NOW).unwrap_err(), ChainError::BadSignature);

    let (mut trusting, blk) = build();
    trusting.assume_valid([blk.header.hash()]);
    trusting.accept_nonblock(&blk, NOW).unwrap();

    // Everything else is still checked: an overspend under the same mark is refused.
    let (mut c, b) = setup();
    let (mut tx, _, _) = pay_from_coinbase(&c, &b[1], lock(&key(2)));
    tx.outputs[0].value += FEE + 1;
    let blk = next_block(&c, vec![tx]);
    c.assume_valid([blk.header.hash()]);
    assert_eq!(c.accept_nonblock(&blk, NOW).unwrap_err(), ChainError::Overspend);
}

// ───────────── partially signed transactions between wallets ─────────────

#[test]
fn three_wallets_share_a_multisig_by_passing_text() {
    let p = Params::regtest();
    let wallets: Vec<Wallet> = (0..3).map(|_| Wallet::generate().0).collect();
    // Each owner sends their public key as text; everyone builds the same policy.
    let texts: Vec<String> = wallets.iter().map(|w| w.public_key_text(0)).collect();
    let keys: Vec<Vec<u8>> = texts.iter().map(|t| wallet::key_from_text(t).unwrap()).collect();
    assert_eq!(keys[1], wallets[1].public_key(0));
    assert!(wallet::key_from_text(&texts[0][..texts[0].len() - 1]).is_none(), "a cut-off key is refused");
    let policy = Policy::new(vec![Branch::multisig(2, keys.clone())]).unwrap();
    let policy_text = wallet::policy_to_text(&policy);
    assert_eq!(wallet::policy_from_text(&policy_text).unwrap().lock(), policy.lock());
    assert!(wallet::policy_from_text(&texts[0]).is_none(), "a key is not a policy");

    let coin = (OutPoint { txid: [5; 32], vout: 1 }, UtxoEntry { out: TxOut { value: 10 * COIN, lock: policy.lock() }, height: 3, coinbase: false });
    let dust = MempoolConfig::for_params(&p).dust_limit;
    let pst = wallet::policy_send(&p, &policy, 0, None, &[coin], &HashSet::new(), 10, 0, [9; 32], 4 * COIN, DEFAULT_MIN_FEE_PER_KB, dust, b"rent").unwrap();
    assert_eq!(pst.fee(), 10 * COIN - pst.tx.outputs.iter().map(|o| o.value).sum::<u64>());
    let text = pst.to_text();
    assert!(text.starts_with("nothings-pst1:"));

    // Two owners sign their own copies; a third copy is merged from both.
    let mut a = Pst::from_text(&text).unwrap();
    let mut b = Pst::from_text(&text).unwrap();
    assert_eq!(wallets[0].sign_pst(&mut a, &p), 1);
    assert_eq!(wallets[0].sign_pst(&mut a, &p), 0, "signing twice adds nothing");
    assert_eq!(wallets[2].sign_pst(&mut b, &p), 1);
    assert_eq!(a.finish(p.chain_id), Err(PstError::Incomplete(1)));
    let mut combined = Pst::from_text(&text).unwrap();
    combined.merge(&Pst::from_text(&a.to_text()).unwrap(), p.chain_id).unwrap();
    combined.merge(&b, p.chain_id).unwrap();
    let tx = combined.finish(p.chain_id).unwrap();
    assert!(tx.verify_input(0, p.chain_id, &[10 * COIN]));
    assert_eq!(wallets[1].sign_pst(&mut combined, &p), 0, "nothing left to sign");

    // A copy that lies about the coin's amount, or is another payment, does not merge.
    let mut liar = b.clone();
    liar.amounts[0] += 1;
    assert_eq!(a.clone().merge(&liar, p.chain_id), Err(PstError::Different));
    let mut other = b.clone();
    other.tx.outputs[0].value -= 1;
    assert_eq!(a.clone().merge(&other, p.chain_id), Err(PstError::Different));
    // A forged signature is caught on merge.
    let mut forged = b.clone();
    if let Unlock::Policy(s) = &mut forged.tx.inputs[0].unlock {
        s.sigs[0].1[5] ^= 1;
    }
    assert_eq!(a.clone().merge(&forged, p.chain_id), Err(PstError::BadSignature));
    // Damaged text is refused as a whole.
    let mut damaged = text.clone().into_bytes();
    let mid = damaged.len() / 2;
    damaged[mid] = if damaged[mid] == b'x' { b'y' } else { b'x' };
    assert_eq!(Pst::from_text(&String::from_utf8(damaged).unwrap()), Err(PstError::Unreadable));
}

#[test]
fn a_reorg_that_makes_a_coin_younger_drops_its_relative_lock_spend_from_the_mempool() {
    use nothings_chain::chain::AppliedChange;
    let (mut c, b) = setup();
    c.take_events();
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    let vault = Policy::new(vec![Branch::single(key(2).public()).with_older(3)]).unwrap();
    let fork_point = c.tip_hash();
    let base = c.height();
    let (fund_tx, _, _) = pay_from_coinbase(&c, &b[0], vault.lock());
    mine(&mut c, vec![fund_tx.clone()]).unwrap(); // created at base + 1
    mine_empty(&mut c, 2);
    let mut pst = draft(&c, &vault, 0, None, c.height() + 1, COIN).unwrap();
    sign(&mut pst, &c, &[2]);
    let spend = pst.finish(c.params.chain_id).unwrap();
    m.accept(&c, spend.clone(), NOW).unwrap();
    c.take_events();

    // A longer branch where the same coin is created two nonblocks later.
    let mut parent = fork_point;
    for h in base + 1..=base + 4 {
        let txs = if h == base + 3 { vec![fund_tx.clone()] } else { vec![] };
        let blk = block_on(&c, parent, h, 3, Nonblock::VERSION, txs);
        c.accept_nonblock(&blk, NOW).unwrap();
        parent = blk.header.hash();
    }
    assert_eq!((c.tip_hash(), c.height()), (parent, base + 4));
    let changes = AppliedChange::from_events(&c.take_events());
    m.apply_changes(&c, &changes, NOW);
    assert!(!m.contains(&spend.txid()), "the coin is only two deep now: the spend must wait");
    m.check_consistency().unwrap();
    assert_eq!(m.accept(&c, spend.clone(), NOW), Err(MempoolError::TimeLocked));
    mine_empty(&mut c, 1);
    m.accept(&c, spend, NOW).unwrap();
}

#[test]
fn a_swap_sweep_takes_every_coin_in_one_output() {
    let (mut c, b) = setup();
    let secret = [44u8; 32];
    let htlc = Policy::htlc(Transaction::hashlock_of(&secret), key(2).public(), key(3).public(), (c.height() + 50) as u32).unwrap();
    let (_, v1) = fund(&mut c, &b[0], &htlc);
    let (_, v2) = fund(&mut c, &b[1], &htlc);
    let utxos = c.utxos_for(&[htlc.lock()]).unwrap();
    let mtp = c.median_time_past(&c.tip_hash()).unwrap();
    let next = c.height() + 1;
    let sweep = |secret| wallet::policy_sweep(&c.params, &htlc, 0, secret, &utxos, &HashSet::new(), next, mtp, lock(&key(9)), DEFAULT_MIN_FEE_PER_KB, dust(&c));
    assert_eq!(sweep(None).unwrap_err(), WalletError::WrongSecret);
    let mut pst = sweep(Some(secret)).unwrap();
    assert_eq!(pst.tx.inputs.len(), 2, "every coin of the contract");
    assert_eq!(pst.tx.outputs.len(), 1, "nothing goes back to the contract");
    assert_eq!(pst.tx.outputs[0].lock, lock(&key(9)));
    let fee = pst.fee();
    assert!(fee > 0 && fee < FEE, "a fair fee, not the change: {fee}");
    assert_eq!(pst.tx.outputs[0].value + fee, v1 + v2);
    for i in 0..2 {
        assert!(pst.tx.sign_input(i, &key(2), c.params.chain_id, &pst.amounts));
    }
    let tx = pst.finish(c.params.chain_id).unwrap();
    let mut m = Mempool::new(MempoolConfig::for_params(&c.params));
    m.accept(&c, tx.clone(), NOW).expect("the pool takes the sweep at the minimum fee rate");
    mine(&mut c, vec![tx]).unwrap();
    assert!(c.utxos_for(&[htlc.lock()]).unwrap().is_empty());
    // The refund way sees no coin before its time.
    let utxos = c.utxos_for(&[htlc.lock()]).unwrap();
    assert!(wallet::policy_sweep(&c.params, &htlc, 1, None, &utxos, &HashSet::new(), next, mtp, lock(&key(9)), DEFAULT_MIN_FEE_PER_KB, dust(&c)).is_err());
}
