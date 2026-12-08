//! Partially signed transactions: how the owners of a multisig coin (or the parties of a
//! hash-locked contract) pass a payment around until enough of them have signed.
//!
//! A `Pst` is the transaction with some signatures missing, plus the amount of every coin
//! it spends. Signatures commit to those amounts (sighash v3), so a signer can show the
//! true fee from the file alone, and a file that lies about an amount yields signatures
//! the network refuses. Each signer adds signatures with `Wallet::sign_pst`; `merge`
//! combines copies signed by different people; `finish` gives the transaction to send.

use crate::armor;
use crate::codec::{DecodeError, Reader, write_varint};
use crate::keys::{PUBKEY_BYTES, SIG_BYTES};
use crate::params::MAX_MONEY;
use crate::policy::{Branch, MAX_PATH, PolicySpend};
use crate::tx::{MAX_MEMO_BYTES, MAX_TX_BYTES, OutPoint, Transaction, TxIn, TxOut, Unlock};
use thiserror::Error;

pub const TEXT_PREFIX: &str = "nothings-pst1";
const MAGIC: &[u8; 4] = b"NPST";
const FORMAT: u8 = 2; // 2: ML-DSA-87 + SLH-DSA keys and signatures

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PstError {
    #[error("not a partially signed transaction, or damaged in copying")]
    Unreadable,
    #[error("these are two different transactions")]
    Different,
    #[error("a signature in it is invalid")]
    BadSignature,
    #[error("not enough signatures yet: {0} missing")]
    Incomplete(usize),
    #[error("the finished transaction is invalid: {0}")]
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pst {
    /// Inputs carry the signatures gathered so far (possibly none).
    pub tx: Transaction,
    /// Amount of the coin each input spends, in input order.
    pub amounts: Vec<u64>,
}

impl Pst {
    /// Input amounts less outputs (0 if the outputs are larger). Never overflows, whatever
    /// the file says: `decode` refuses amounts past the coin supply, and a `Pst` built in
    /// memory is summed in 128 bits.
    pub fn fee(&self) -> u64 {
        let inp: u128 = self.amounts.iter().map(|a| u128::from(*a)).sum();
        let out: u128 = self.tx.outputs.iter().map(|o| u128::from(o.value)).sum();
        u64::try_from(inp.saturating_sub(out)).unwrap_or(u64::MAX)
    }

    /// Signatures still needed across all inputs.
    pub fn missing(&self) -> usize {
        self.tx
            .inputs
            .iter()
            .map(|i| match &i.unlock {
                Unlock::Key { signature, .. } => usize::from(signature.is_empty()),
                Unlock::Policy(p) => usize::from(p.branch.threshold).saturating_sub(p.sigs.len()),
                Unlock::Coinbase(_) => 0,
            })
            .sum()
    }

    pub fn is_complete(&self) -> bool {
        self.missing() == 0
    }

    /// Every signature present verifies against this transaction and these amounts.
    pub fn signatures_valid(&self, chain_id: u32) -> bool {
        if self.amounts.len() != self.tx.inputs.len() {
            return false;
        }
        let parts = self.tx.sighash_parts(&self.amounts);
        self.tx.inputs.iter().enumerate().all(|(idx, input)| {
            let h = self.tx.sighash_with(&parts, idx, chain_id);
            match &input.unlock {
                Unlock::Key { pubkey, signature } => signature.is_empty() || crate::keys::verify(pubkey, signature, &h),
                Unlock::Policy(p) => p.sigs.iter().all(|(k, s)| p.branch.keys.get(usize::from(*k)).is_some_and(|key| crate::keys::verify(key, s, &h))),
                Unlock::Coinbase(_) => false,
            }
        })
    }

    /// Add the signatures of `other` (the same transaction signed by someone else).
    pub fn merge(&mut self, other: &Pst, chain_id: u32) -> Result<(), PstError> {
        if self.unsigned_id() != other.unsigned_id() || self.amounts != other.amounts {
            return Err(PstError::Different);
        }
        if !other.signatures_valid(chain_id) {
            return Err(PstError::BadSignature);
        }
        for (mine, theirs) in self.tx.inputs.iter_mut().zip(&other.tx.inputs) {
            match (&mut mine.unlock, &theirs.unlock) {
                (Unlock::Key { signature, .. }, Unlock::Key { signature: s, .. }) if signature.is_empty() => *signature = s.clone(),
                (Unlock::Policy(a), Unlock::Policy(b)) => {
                    for (k, s) in &b.sigs {
                        if a.sigs.len() < usize::from(a.branch.threshold) && !a.sigs.iter().any(|(i, _)| i == k) {
                            let at = a.sigs.iter().position(|(i, _)| i > k).unwrap_or(a.sigs.len());
                            a.sigs.insert(at, (*k, s.clone()));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The signed transaction, once every input has what it needs.
    pub fn finish(&self, chain_id: u32) -> Result<Transaction, PstError> {
        let missing = self.missing();
        if missing > 0 {
            return Err(PstError::Incomplete(missing));
        }
        self.tx.check().map_err(|e| PstError::Invalid(e.to_string()))?;
        if self.amounts.len() != self.tx.inputs.len() {
            return Err(PstError::BadSignature);
        }
        let parts = self.tx.sighash_parts(&self.amounts);
        if !(0..self.tx.inputs.len()).all(|i| self.tx.verify_input_with(&parts, i, chain_id)) {
            return Err(PstError::BadSignature);
        }
        Ok(self.tx.clone())
    }

    /// Identity of the transaction without any signatures: two copies of one payment match.
    fn unsigned_id(&self) -> crate::hash::Hash256 {
        let mut t = self.tx.clone();
        for i in &mut t.inputs {
            match &mut i.unlock {
                Unlock::Key { signature, .. } => signature.clear(),
                Unlock::Policy(p) => p.sigs.clear(),
                Unlock::Coinbase(_) => {}
            }
        }
        crate::hash::sha256d(&self.encode_with(&t))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(&self.tx)
    }

    fn encode_with(&self, tx: &Transaction) -> Vec<u8> {
        let mut o = MAGIC.to_vec();
        o.push(FORMAT);
        o.extend_from_slice(&tx.version.to_le_bytes());
        write_varint(&mut o, tx.inputs.len() as u64);
        for (i, amount) in tx.inputs.iter().zip(&self.amounts) {
            o.extend_from_slice(&i.prevout.txid);
            o.extend_from_slice(&i.prevout.vout.to_le_bytes());
            o.extend_from_slice(&amount.to_le_bytes());
            match &i.unlock {
                Unlock::Key { pubkey, signature } => {
                    o.push(1);
                    o.extend_from_slice(pubkey);
                    o.push(u8::from(!signature.is_empty()));
                    o.extend_from_slice(signature);
                }
                Unlock::Policy(p) => {
                    o.push(2);
                    p.branch.write(&mut o);
                    o.push(p.path.len() as u8);
                    for h in &p.path {
                        o.extend_from_slice(h);
                    }
                    o.push(p.sigs.len() as u8);
                    for (k, s) in &p.sigs {
                        o.push(*k);
                        o.extend_from_slice(s);
                    }
                    if let Some(pre) = &p.preimage {
                        o.extend_from_slice(pre);
                    }
                }
                Unlock::Coinbase(_) => o.push(0),
            }
        }
        write_varint(&mut o, tx.outputs.len() as u64);
        for t in &tx.outputs {
            o.extend_from_slice(&t.value.to_le_bytes());
            o.extend_from_slice(&t.lock);
        }
        write_varint(&mut o, tx.memo.len() as u64);
        o.extend_from_slice(&tx.memo);
        o.extend_from_slice(&tx.lock_time.to_le_bytes());
        o
    }

    pub fn decode(bytes: &[u8]) -> Result<Pst, DecodeError> {
        if bytes.len() > 2 * MAX_TX_BYTES {
            return Err(DecodeError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        if &r.array::<4>()? != MAGIC || r.u8()? != FORMAT {
            return Err(DecodeError::NonCanonical);
        }
        let version = r.u32()?;
        let n = r.count(32 + 4 + 8 + 1)?;
        let (mut inputs, mut amounts) = (crate::codec::prealloc(n), crate::codec::prealloc(n));
        for _ in 0..n {
            let prevout = OutPoint { txid: r.array()?, vout: r.u32()? };
            amounts.push(r.u64()?);
            let unlock = match r.u8()? {
                1 => {
                    let pubkey = r.bytes(PUBKEY_BYTES)?;
                    let signature = match r.u8()? {
                        0 => Vec::new(),
                        1 => r.bytes(SIG_BYTES)?,
                        _ => return Err(DecodeError::NonCanonical),
                    };
                    Unlock::Key { pubkey, signature }
                }
                2 => {
                    let branch = Branch::read(&mut r)?;
                    let plen = usize::from(r.u8()?);
                    if plen > MAX_PATH {
                        return Err(DecodeError::TooLarge);
                    }
                    let path = (0..plen).map(|_| r.array()).collect::<Result<Vec<_>, _>>()?;
                    let m = usize::from(r.u8()?);
                    if m > usize::from(branch.threshold) {
                        return Err(DecodeError::NonCanonical);
                    }
                    let mut sigs: Vec<(u8, Vec<u8>)> = crate::codec::prealloc(m);
                    for _ in 0..m {
                        let k = r.u8()?;
                        if usize::from(k) >= branch.keys.len() || sigs.last().is_some_and(|(p, _)| *p >= k) {
                            return Err(DecodeError::NonCanonical);
                        }
                        sigs.push((k, r.bytes(SIG_BYTES)?));
                    }
                    let preimage = if branch.hashlock.is_some() { Some(r.array()?) } else { None };
                    Unlock::Policy(Box::new(PolicySpend { branch, path, sigs, preimage }))
                }
                _ => return Err(DecodeError::NonCanonical),
            };
            inputs.push(TxIn { prevout, unlock });
        }
        let n_out = r.count(40)?;
        let outputs = (0..n_out).map(|_| Ok(TxOut { value: r.u64()?, lock: r.array()? })).collect::<Result<Vec<_>, DecodeError>>()?;
        let memo_len = r.count(1)?;
        if memo_len > MAX_MEMO_BYTES {
            return Err(DecodeError::TooLarge);
        }
        let memo = r.bytes(memo_len)?;
        let lock_time = r.u32()?;
        r.finish()?;
        // Amounts come from whoever wrote the file: no amount, and no total of amounts or of
        // outputs, may exceed every coin there will ever be.
        fn within(vals: impl Iterator<Item = u64>) -> bool {
            vals.into_iter().try_fold(0u64, |s, v| s.checked_add(v).filter(|t| *t <= MAX_MONEY)).is_some()
        }
        if !within(amounts.iter().copied()) || !within(outputs.iter().map(|o| o.value)) {
            return Err(DecodeError::TooLarge);
        }
        Ok(Pst { tx: Transaction { version, inputs, outputs, memo, lock_time }, amounts })
    }

    pub fn to_text(&self) -> String {
        armor::encode(TEXT_PREFIX, &self.encode())
    }

    pub fn from_text(text: &str) -> Result<Pst, PstError> {
        armor::decode(TEXT_PREFIX, text).and_then(|b| Pst::decode(&b).ok()).ok_or(PstError::Unreadable)
    }
}
