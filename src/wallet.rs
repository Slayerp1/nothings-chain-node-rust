//! A small wallet: one recovery phrase, any number of addresses.
//!
//! The recovery phrase is 24 English words (BIP-39 wordlist) that encode a 32-byte
//! secret directly; this is NOT the BIP-39 seed stretching, so other BIP-39 wallets
//! derive different keys from the same words. The address key comes from
//! `sha256("nothings/wallet/v1/key" || secret || index_le)` fed to `Keypair::from_seed`.
//! That derivation is frozen: a known-answer test pins it, because coins will sit on it.
//!
//! Index 0 is the primary address (mining rewards and change); further indexes are extra
//! receiving addresses. Everything here is pure: it takes a UTXO list and returns a signed
//! transaction, and touches no network.

use crate::address;
use crate::armor;
use crate::chain::UtxoEntry;
use crate::codec::write_varint;
use crate::hash::{Hash256, sha256};
use crate::keys::{Keypair, PUBKEY_BYTES, SIG_BYTES};
use crate::mempool::fee_for;
use crate::params::Params;
use crate::policy::{Branch, Policy, PolicySpend};
use crate::pst::Pst;
use crate::tx::{MAX_MEMO_BYTES, MAX_TX_BYTES, OutPoint, Transaction, TxIn, TxOut, Unlock};
use bip39::{Language, Mnemonic};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use zeroize::Zeroizing;

const KEY_DOMAIN: &[u8] = b"nothings/wallet/v1/key";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WalletError {
    #[error("not a valid 24-word recovery phrase")]
    BadPhrase,
    #[error("nothing to send: amount is zero")]
    ZeroAmount,
    #[error("memo longer than {MAX_MEMO_BYTES} bytes")]
    MemoTooLong,
    #[error("not enough spendable coins: have {have} units, need {need}")]
    Insufficient { have: u64, need: u64 },
    #[error("the transaction would be too large; send in smaller parts")]
    TooLarge,
    #[error("amount is below the dust limit ({0} units)")]
    Dust(u64),
    #[error("the policy has no such branch")]
    NoSuchBranch,
    #[error("the secret is missing or does not match the hash lock")]
    WrongSecret,
}

/// Spendable and still-maturing balances, in units (1 coin = 10^8 units).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Balance {
    pub spendable: u64,
    /// Mined coins that are not yet 100 nonblocks deep.
    pub immature: u64,
}

/// Most addresses one wallet hands out (each costs a few milliseconds of key derivation).
pub const MAX_ADDRESSES: u32 = 1_000;

pub struct Wallet {
    secret: Zeroizing<[u8; 32]>,
    /// Addresses 0..count are in use; payments may spend from any of them.
    count: u32,
}

impl Wallet {
    /// A new random wallet and its 24-word phrase. The caller must show the phrase to the
    /// owner once and then forget it.
    pub fn generate() -> (Wallet, Zeroizing<String>) {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut secret[..]).expect("operating system randomness");
        let phrase = Zeroizing::new(Mnemonic::from_entropy_in(Language::English, &secret[..]).expect("32 bytes").to_string());
        (Wallet { secret, count: 1 }, phrase)
    }

    pub fn from_phrase(phrase: &str) -> Result<Wallet, WalletError> {
        let m = Mnemonic::parse_in_normalized(Language::English, phrase.trim()).map_err(|_| WalletError::BadPhrase)?;
        let (entropy, len) = m.to_entropy_array();
        if len != 32 {
            return Err(WalletError::BadPhrase); // only 24-word phrases
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&entropy[..32]);
        Ok(Wallet { secret, count: 1 })
    }

    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(Mnemonic::from_entropy_in(Language::English, &self.secret[..]).expect("32 bytes").to_string())
    }

    fn keypair(&self, index: u32) -> Keypair {
        let mut m = Zeroizing::new(KEY_DOMAIN.to_vec());
        m.extend_from_slice(&self.secret[..]);
        m.extend_from_slice(&index.to_le_bytes());
        Keypair::from_seed(&sha256(&m))
    }

    /// Use addresses `0..count` (at least the first one) when spending.
    pub fn with_addresses(mut self, count: u32) -> Wallet {
        self.count = count.clamp(1, MAX_ADDRESSES);
        self
    }

    /// The lock of the primary address (index 0): mining rewards and change go there.
    pub fn lock(&self) -> Hash256 {
        self.lock_at(0)
    }

    pub fn lock_at(&self, index: u32) -> Hash256 {
        self.keypair(index).lock()
    }

    pub fn address(&self, params: &Params) -> String {
        self.address_at(params, 0)
    }

    pub fn address_at(&self, params: &Params, index: u32) -> String {
        address::encode(params, &self.lock_at(index))
    }

    /// The hybrid public key of address `index`, for a multisig partner or a contract.
    pub fn public_key(&self, index: u32) -> Vec<u8> {
        self.keypair(index).public()
    }

    /// Text form of `public_key(index)` to pass to a partner.
    pub fn public_key_text(&self, index: u32) -> String {
        key_to_text(&self.public_key(index))
    }

    /// Which of this wallet's addresses in use (if any) has this public key.
    pub fn index_of_key(&self, pubkey: &[u8]) -> Option<u32> {
        (0..self.count).find(|i| self.public_key(*i) == pubkey)
    }

    /// Build and sign a payment of `amount` units to `to`, taking inputs from `utxos`
    /// (any of this wallet's addresses in use; skipping `reserved`: outpoints a pending
    /// transaction already spends). `fee_per_kb` is in units per 1000 bytes. Change returns to
    /// the primary address. Returns the signed transaction and the fee it pays.
    #[allow(clippy::too_many_arguments)]
    pub fn build_send(
        &self,
        params: &Params,
        utxos: &[(OutPoint, UtxoEntry)],
        reserved: &HashSet<OutPoint>,
        next_height: u64,
        to: Hash256,
        amount: u64,
        fee_per_kb: u64,
        dust_limit: u64,
        memo: &[u8],
    ) -> Result<(Transaction, u64), WalletError> {
        let mut pst = self.plan_send(params, utxos, reserved, next_height, to, amount, fee_per_kb, dust_limit, memo)?;
        let fee = pst.fee();
        self.sign_pst(&mut pst, params);
        Ok((pst.tx, fee))
    }

    /// The same payment as `build_send`, laid out but not signed: its fee is already final
    /// (it is computed for the signed size). Signing is the slow part (SLH-DSA), so a window
    /// can show and re-price this as often as it likes and sign only once, on confirmation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send(
        &self,
        params: &Params,
        utxos: &[(OutPoint, UtxoEntry)],
        reserved: &HashSet<OutPoint>,
        next_height: u64,
        to: Hash256,
        amount: u64,
        fee_per_kb: u64,
        dust_limit: u64,
        memo: &[u8],
    ) -> Result<Pst, WalletError> {
        let keys: Vec<Keypair> = (0..self.count).map(|i| self.keypair(i)).collect();
        let by_lock: HashMap<Hash256, usize> = keys.iter().enumerate().map(|(i, k)| (k.lock(), i)).collect();
        let coins: Vec<Coin> = utxos
            .iter()
            .filter(|(op, e)| by_lock.contains_key(&e.out.lock) && !reserved.contains(op) && !(e.coinbase && next_height.saturating_sub(e.height) < params.coinbase_maturity))
            .map(|(op, e)| Coin { op: *op, value: e.out.value, unlock: TxIn::key(*op, keys[by_lock[&e.out.lock]].public()).unlock })
            .collect();
        let payment = Payment { to, amount, fee_per_kb, dust_limit, memo, change: keys[0].lock() };
        plan(coins, &payment)
    }

    /// Add this wallet's signatures (any address in use) to every input it can sign.
    /// Returns how many signatures were added.
    pub fn sign_pst(&self, pst: &mut Pst, params: &Params) -> usize {
        let keys: Vec<Keypair> = (0..self.count).map(|i| self.keypair(i)).collect();
        let publics: Vec<Vec<u8>> = keys.iter().map(Keypair::public).collect();
        // Plain inputs first, on every core: an SLH-DSA signature takes a good part of a
        // second, and a payment may spend dozens of coins. Their sighashes do not depend on
        // each other's signatures, so the order does not matter.
        let jobs: Vec<(usize, &Keypair)> = pst
            .tx
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| match &input.unlock {
                Unlock::Key { pubkey, signature } if signature.is_empty() => publics.iter().position(|p| p == pubkey).map(|k| (idx, &keys[k])),
                _ => None,
            })
            .collect();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(jobs.len()).max(1);
        let (tx, amounts, jobs) = (&pst.tx, &pst.amounts, &jobs);
        let signed: Vec<(usize, Vec<u8>)> = std::thread::scope(|s| {
            let workers: Vec<_> =
                (0..threads).map(|t| s.spawn(move || jobs.iter().skip(t).step_by(threads).map(|(idx, k)| (*idx, k.sign(&tx.sighash(*idx, params.chain_id, amounts)))).collect::<Vec<_>>())).collect();
            workers.into_iter().flat_map(|w| w.join().expect("signing thread")).collect()
        });
        let mut added = 0;
        for (idx, sig) in signed {
            if let Unlock::Key { signature, .. } = &mut pst.tx.inputs[idx].unlock {
                *signature = sig;
                added += 1;
            }
        }
        // Policy inputs (shared addresses, savings, swaps): one by one.
        for idx in 0..pst.tx.inputs.len() {
            for k in &keys {
                let before = pst.missing();
                let pk = k.public();
                let wanted = match &pst.tx.inputs[idx].unlock {
                    Unlock::Key { pubkey, signature } => *pubkey == pk && signature.is_empty(),
                    Unlock::Policy(p) => {
                        p.sigs.len() < usize::from(p.branch.threshold) && p.branch.keys.iter().position(|x| *x == pk).is_some_and(|i| !p.sigs.iter().any(|(j, _)| usize::from(*j) == i))
                    }
                    Unlock::Coinbase(_) => false,
                };
                if wanted && pst.tx.sign_input(idx, k, params.chain_id, &pst.amounts) && pst.missing() < before {
                    added += 1;
                }
            }
        }
        added
    }
}

/// A coin a payment may use, and how it would be opened (unsigned).
struct Coin {
    op: OutPoint,
    value: u64,
    unlock: Unlock,
}

struct Payment<'a> {
    to: Hash256,
    amount: u64,
    fee_per_kb: u64,
    dust_limit: u64,
    memo: &'a [u8],
    change: Hash256,
}

/// Encoded size of an input once signed (signatures have fixed lengths).
fn signed_input_len(u: &Unlock) -> usize {
    36 + 1
        + match u {
            Unlock::Key { .. } => 3 + PUBKEY_BYTES + 3 + SIG_BYTES,
            Unlock::Policy(p) => PolicySpend::signed_len(&p.branch, p.path.len()),
            Unlock::Coinbase(_) => 32,
        }
}

fn varint_len(n: usize) -> usize {
    let mut v = Vec::new();
    write_varint(&mut v, n as u64);
    v.len()
}

/// Choose coins (largest first) for `payment` and lay out the unsigned transaction: one
/// output to the payee and, unless it would be dust, change. Fees are for the SIGNED size.
fn plan(mut coins: Vec<Coin>, payment: &Payment) -> Result<Pst, WalletError> {
    let Payment { to, amount, fee_per_kb, dust_limit, memo, change } = *payment;
    if amount == 0 {
        return Err(WalletError::ZeroAmount);
    }
    if amount < dust_limit {
        return Err(WalletError::Dust(dust_limit));
    }
    if memo.len() > MAX_MEMO_BYTES {
        return Err(WalletError::MemoTooLong);
    }
    let have: u64 = coins.iter().map(|c| c.value).sum();
    coins.sort_by(|a, b| b.value.cmp(&a.value).then(a.op.txid.cmp(&b.op.txid)).then(a.op.vout.cmp(&b.op.vout)));
    let base =
        |outputs: usize| Transaction { version: Transaction::VERSION, inputs: vec![], outputs: vec![TxOut { value: 1, lock: change }; outputs], memo: memo.to_vec(), lock_time: 0 }.encode().len();
    let (base1, base2) = (base(1), base(2));
    let mut chosen = 0usize;
    let mut sum = 0u64;
    let mut inputs_len = 0usize;
    let size = |n: usize, inputs_len: usize, base: usize| base + inputs_len + varint_len(n) - varint_len(0);
    let (fee, change_value) = loop {
        if chosen == coins.len() {
            let extra = coins.first().map_or(signed_input_len(&TxIn::key(OutPoint::NULL, vec![0; PUBKEY_BYTES]).unlock), |c| signed_input_len(&c.unlock));
            let need = amount.saturating_add(fee_for(size(chosen.max(1), inputs_len.max(extra), base2), fee_per_kb));
            return Err(WalletError::Insufficient { have, need });
        }
        sum += coins[chosen].value;
        inputs_len += signed_input_len(&coins[chosen].unlock);
        chosen += 1;
        let size2 = size(chosen, inputs_len, base2);
        if size2 > MAX_TX_BYTES {
            return Err(WalletError::TooLarge);
        }
        let fee2 = fee_for(size2, fee_per_kb);
        if sum >= amount + fee2 {
            let c = sum - amount - fee2;
            if c >= dust_limit {
                break (fee2, c);
            }
            // Change would be dust: give it to the miners and drop that output.
            let fee1 = fee_for(size(chosen, inputs_len, base1), fee_per_kb);
            if sum >= amount + fee1 {
                break (sum - amount, 0);
            }
        }
    };
    let _ = fee;
    let mut outputs = vec![TxOut { value: amount, lock: to }];
    if change_value > 0 {
        outputs.push(TxOut { value: change_value, lock: change });
    }
    coins.truncate(chosen);
    let amounts = coins.iter().map(|c| c.value).collect();
    let tx = Transaction { version: Transaction::VERSION, inputs: coins.into_iter().map(|c| TxIn { prevout: c.op, unlock: c.unlock }).collect(), outputs, memo: memo.to_vec(), lock_time: 0 };
    Ok(Pst { tx, amounts })
}

/// Could `branch` spend a coin created at `created` in a nonblock at `height` (parent's
/// median time past `mtp`)? The time locks only; signatures and secret come later.
pub fn branch_ready(branch: &Branch, created: u64, height: u64, mtp: u64) -> bool {
    crate::policy::lock_reached(branch.after, height, mtp) && height.saturating_sub(created) >= u64::from(branch.older)
}

/// Lay out a payment from the coins of `policy` through `branch` (unsigned): `amount` to
/// `to`, change back to the policy itself. `preimage` is the secret if the branch has a
/// hash lock. Coins whose time locks are not reached at `next_height`/`mtp` are left out.
/// The owners then sign with `Wallet::sign_pst` and pass it on until `Pst::finish` works.
#[allow(clippy::too_many_arguments)]
pub fn policy_send(
    params: &Params,
    policy: &Policy,
    branch: usize,
    preimage: Option<[u8; 32]>,
    utxos: &[(OutPoint, UtxoEntry)],
    reserved: &HashSet<OutPoint>,
    next_height: u64,
    mtp: u64,
    to: Hash256,
    amount: u64,
    fee_per_kb: u64,
    dust_limit: u64,
    memo: &[u8],
) -> Result<Pst, WalletError> {
    let b = policy.branches.get(branch).ok_or(WalletError::NoSuchBranch)?;
    if b.hashlock.is_some() != preimage.is_some() || preimage.is_some_and(|p| Some(crate::hash::sha256(&p)) != b.hashlock) {
        return Err(WalletError::WrongSecret);
    }
    let lock = policy.lock();
    let path = policy.path(branch);
    let coins: Vec<Coin> = utxos
        .iter()
        .filter(|(op, e)| {
            e.out.lock == lock && !reserved.contains(op) && !(e.coinbase && next_height.saturating_sub(e.height) < params.coinbase_maturity) && branch_ready(b, e.height, next_height, mtp)
        })
        .map(|(op, e)| Coin { op: *op, value: e.out.value, unlock: Unlock::Policy(Box::new(PolicySpend { branch: b.clone(), path: path.clone(), sigs: Vec::new(), preimage })) })
        .collect();
    plan(coins, &Payment { to, amount, fee_per_kb, dust_limit, memo, change: lock })
}

/// Text form of a public key for a partner (`nothings-key1:...`).
pub fn key_to_text(pubkey: &[u8]) -> String {
    armor::encode(KEY_PREFIX, pubkey)
}

pub fn key_from_text(text: &str) -> Option<Vec<u8>> {
    armor::decode(KEY_PREFIX, text).filter(|k| k.len() == PUBKEY_BYTES)
}

/// Text form of a policy, so every owner can watch and sign for it (`nothings-policy1:...`).
pub fn policy_to_text(policy: &Policy) -> String {
    armor::encode(POLICY_PREFIX, &policy.encode())
}

pub fn policy_from_text(text: &str) -> Option<Policy> {
    armor::decode(POLICY_PREFIX, text).and_then(|b| Policy::decode(&b).ok())
}

const KEY_PREFIX: &str = "nothings-key1";
const POLICY_PREFIX: &str = "nothings-policy1";

/// Add up a UTXO list for one lock.
pub fn balance(lock: &Hash256, utxos: &[(OutPoint, UtxoEntry)], reserved: &HashSet<OutPoint>, next_height: u64, maturity: u64) -> Balance {
    balance_of(std::slice::from_ref(lock), utxos, reserved, next_height, maturity)
}

/// Add up a UTXO list for several locks.
pub fn balance_of(locks: &[Hash256], utxos: &[(OutPoint, UtxoEntry)], reserved: &HashSet<OutPoint>, next_height: u64, maturity: u64) -> Balance {
    let mut b = Balance::default();
    for (op, e) in utxos {
        if !locks.contains(&e.out.lock) || reserved.contains(op) {
            continue;
        }
        if e.coinbase && next_height.saturating_sub(e.height) < maturity {
            b.immature += e.out.value;
        } else {
            b.spendable += e.out.value;
        }
    }
    b
}
