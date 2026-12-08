use crate::codec::{DecodeError, Reader, write_varint};
use crate::hash::{Hash256, sha256, sha256d};
use crate::keys::{self, Keypair, PUBKEY_BYTES, SIG_BYTES};
use crate::params::MAX_MONEY;
use crate::policy::{MAX_PATH, PolicySpend};
use thiserror::Error;

pub const MAX_COINBASE_HEIGHT_BYTES: usize = 8;
/// Consensus cap on the free-form payload carried by a transaction (text or a
/// small image, see docs/MEMO.md). Relay policy is stricter (mempool default
/// 32 KiB) and can be tightened or relaxed without a fork; this cap cannot.
pub const MAX_MEMO_BYTES: usize = 64 * 1024;

/// A memo as text to show, or `None` when it is not plain text (not UTF-8, or it holds
/// control characters such as line breaks or escape codes, which could fake other lines of
/// a terminal or window). Invisible formatting characters are taken out: the direction
/// overrides and isolates (U+202A-202E, U+2066-2069), direction marks, zero-width
/// characters and the byte order mark. With them a memo can show its words in another
/// order than they are stored, "pay 1 to" reading as "pay 100 to" next to an amount, or
/// hide text altogether.
pub fn memo_text(memo: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(memo).ok()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    let hidden = |c: char| matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}');
    Some(text.chars().filter(|c| !hidden(*c)).collect())
}
/// Consensus cap on one serialized transaction.
/// Large enough for about 27 hybrid-signed inputs (37 KB each), or a 15-of-15 shared
/// address (15 keys and 15 signatures, about 560 KB) with room to spare.
pub const MAX_TX_BYTES: usize = 1_000_000;
const SIGHASH_DOMAIN: &[u8] = b"nothings/sighash/v3";
/// Smallest encoded input: a coinbase (outpoint, kind, 32-byte height field).
const TXIN_MIN: usize = 32 + 4 + 1 + COINBASE_KEY_BYTES;
/// A coinbase input carries its height in a 32-byte field and no signature.
const COINBASE_KEY_BYTES: usize = 32;
const TXOUT_MIN: usize = 8 + 32;
/// Smallest encoding of a valid transaction: version, one input (a coinbase input is
/// the smallest), one output, an empty memo and the lock time. `check` refuses a
/// transaction without inputs or outputs, so a nonblock with `n` transactions has at
/// least `n * MIN_TX_BYTES` bytes; decoders use it to bound a count read from the wire.
pub const MIN_TX_BYTES: usize = 4 + 1 + TXIN_MIN + 1 + TXOUT_MIN + 1 + 4;
/// Input kinds on the wire.
const KIND_COINBASE: u8 = 0;
const KIND_KEY: u8 = 1;
const KIND_POLICY: u8 = 2;

/// What every signature hash of one transaction shares (see `Transaction::sighash_parts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SighashParts {
    body: Hash256,
    spent: Hash256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl OutPoint {
    pub const NULL: OutPoint = OutPoint { txid: [0; 32], vout: u32::MAX };
    pub fn is_null(&self) -> bool {
        *self == Self::NULL
    }
}

/// What opens the coin an input spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unlock {
    /// Coinbase only: its height (u64 LE) and zeros.
    Coinbase([u8; COINBASE_KEY_BYTES]),
    /// A plain address: one hybrid key (ML-DSA-87 then SLH-DSA-SHA2-256s, `PUBKEY_BYTES`) and its
    /// signature (`SIG_BYTES`; empty until signed).
    Key { pubkey: Vec<u8>, signature: Vec<u8> },
    /// A branch of a spending policy (multisig, hash lock, time locks).
    Policy(Box<PolicySpend>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub unlock: Unlock,
}

impl TxIn {
    /// An unsigned plain-address input.
    pub fn key(prevout: OutPoint, pubkey: Vec<u8>) -> TxIn {
        TxIn { prevout, unlock: Unlock::Key { pubkey, signature: Vec::new() } }
    }

    /// An unsigned policy input: the branch, its path, the secret if needed, no signatures yet.
    pub fn policy(prevout: OutPoint, spend: PolicySpend) -> TxIn {
        TxIn { prevout, unlock: Unlock::Policy(Box::new(spend)) }
    }

    /// The lock this input claims to open (to be compared with the spent output's).
    pub fn claimed_lock(&self) -> Option<Hash256> {
        match &self.unlock {
            Unlock::Coinbase(_) => None,
            Unlock::Key { pubkey, .. } => Some(keys::lock_for_pubkey(pubkey)),
            Unlock::Policy(p) => Some(p.lock()),
        }
    }

    /// The plain-address key, if this is that kind of input.
    pub fn pubkey(&self) -> Option<&[u8]> {
        match &self.unlock {
            Unlock::Key { pubkey, .. } => Some(pubkey),
            _ => None,
        }
    }

    /// The plain-address signature, if this is that kind of input.
    pub fn signature_mut(&mut self) -> Option<&mut Vec<u8>> {
        match &mut self.unlock {
            Unlock::Key { signature, .. } => Some(signature),
            _ => None,
        }
    }

    /// Hash the signatures of this input commit to besides the transaction: the policy
    /// branch, so a signature for one branch cannot be moved to another holding the same key.
    fn branch_commitment(&self) -> Hash256 {
        match &self.unlock {
            Unlock::Policy(p) => p.branch.hash(),
            _ => [0; 32],
        }
    }
}

/// Why an input may not spend a coin (beyond signatures, checked separately).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpendError {
    #[error("input does not open the spent output's lock")]
    WrongLock,
    #[error("secret does not match the hash lock")]
    BadPreimage,
    #[error("time lock not reached yet")]
    TimeLocked,
}

impl TxIn {
    /// Does this input open a coin with `lock`, created at `created_height`, in a nonblock
    /// at `height` whose parent has median time past `mtp`? Everything but signatures.
    pub fn check_spend(&self, lock: &Hash256, created_height: u64, height: u64, mtp: u64) -> Result<(), SpendError> {
        if self.claimed_lock().as_ref() != Some(lock) {
            return Err(SpendError::WrongLock);
        }
        if let Unlock::Policy(p) = &self.unlock {
            if !p.preimage_ok() {
                return Err(SpendError::BadPreimage);
            }
            if !crate::policy::lock_reached(p.branch.after, height, mtp) || height.saturating_sub(created_height) < u64::from(p.branch.older) {
                return Err(SpendError::TimeLocked);
            }
        }
        Ok(())
    }
}

/// Is a transaction with this `lock_time` final in a nonblock at `height` whose parent has
/// median time past `mtp`?
pub fn is_final(lock_time: u32, height: u64, mtp: u64) -> bool {
    crate::policy::lock_reached(lock_time, height, mtp)
}

/// `lock` commits to the owner's public keys (see `keys::lock_for_pubkey`) or to a
/// spending policy (see `policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub lock: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    /// Free-form message (UTF-8 by convention, not enforced). Covered by the
    /// signatures and the txid.
    pub memo: Vec<u8>,
    /// Final once the including nonblock's height >= lock_time, or, from
    /// `policy::LOCKTIME_THRESHOLD` on, once the median time past >= lock_time.
    pub lock_time: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TxError {
    #[error("transaction has no inputs or no outputs")]
    Empty,
    #[error("unsupported transaction version")]
    BadVersion,
    #[error("zero-value output")]
    ZeroOutput,
    #[error("amount out of range")]
    AmountRange,
    #[error("duplicate input within transaction")]
    DuplicateInput,
    #[error("null prevout in non-coinbase transaction")]
    NullPrevout,
    #[error("memo too large")]
    MemoTooLarge,
    #[error("transaction too large")]
    TxTooLarge,
    #[error("malformed coinbase")]
    BadCoinbase,
    #[error("input key or signature has the wrong length")]
    BadInputSize,
    #[error("policy input is malformed or not fully signed")]
    BadPolicySpend,
}

pub use crate::keys::lock_for_pubkey;

impl Transaction {
    /// Version 3: inputs carry a kind (plain key or policy), and signatures commit to the
    /// amounts and locks of every input.
    pub const VERSION: u32 = 3;

    fn write_unlock(o: &mut Vec<u8>, u: &Unlock) {
        match u {
            Unlock::Coinbase(h) => {
                o.push(KIND_COINBASE);
                o.extend_from_slice(h);
            }
            Unlock::Key { pubkey, signature } => {
                o.push(KIND_KEY);
                write_varint(o, pubkey.len() as u64);
                o.extend_from_slice(pubkey);
                write_varint(o, signature.len() as u64);
                o.extend_from_slice(signature);
            }
            Unlock::Policy(p) => {
                o.push(KIND_POLICY);
                p.write(o);
            }
        }
    }

    /// Everything, or (for signature hashes) everything but how the inputs are unlocked.
    fn encode_inner(&self, with_unlocks: bool) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&self.version.to_le_bytes());
        write_varint(&mut o, self.inputs.len() as u64);
        for i in &self.inputs {
            o.extend_from_slice(&i.prevout.txid);
            o.extend_from_slice(&i.prevout.vout.to_le_bytes());
            if with_unlocks {
                Self::write_unlock(&mut o, &i.unlock);
            }
        }
        write_varint(&mut o, self.outputs.len() as u64);
        for t in &self.outputs {
            o.extend_from_slice(&t.value.to_le_bytes());
            o.extend_from_slice(&t.lock);
        }
        write_varint(&mut o, self.memo.len() as u64);
        o.extend_from_slice(&self.memo);
        o.extend_from_slice(&self.lock_time.to_le_bytes());
        o
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_inner(true)
    }

    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        let version = r.u32()?;
        let n_in = r.count(TXIN_MIN)?;
        let mut inputs = crate::codec::prealloc(n_in);
        for _ in 0..n_in {
            let prevout = OutPoint { txid: r.array()?, vout: r.u32()? };
            // One canonical form: the kind matches the prevout, lengths are exact, so there
            // is no slack to hide data in and nothing variable to malleate.
            let unlock = match (r.u8()?, prevout.is_null()) {
                (KIND_COINBASE, true) => Unlock::Coinbase(r.array()?),
                (KIND_KEY, false) => {
                    if r.count(1)? != PUBKEY_BYTES {
                        return Err(DecodeError::TooLarge);
                    }
                    let pubkey = r.bytes(PUBKEY_BYTES)?;
                    if r.count(1)? != SIG_BYTES {
                        return Err(DecodeError::TooLarge);
                    }
                    Unlock::Key { pubkey, signature: r.bytes(SIG_BYTES)? }
                }
                (KIND_POLICY, false) => Unlock::Policy(Box::new(PolicySpend::read(r)?)),
                _ => return Err(DecodeError::NonCanonical),
            };
            inputs.push(TxIn { prevout, unlock });
        }
        let n_out = r.count(TXOUT_MIN)?;
        let mut outputs = crate::codec::prealloc(n_out);
        for _ in 0..n_out {
            outputs.push(TxOut { value: r.u64()?, lock: r.array()? });
        }
        let memo_len = r.count(1)?;
        if memo_len > MAX_MEMO_BYTES {
            return Err(DecodeError::TooLarge);
        }
        let mut memo = crate::codec::prealloc(memo_len);
        for _ in 0..memo_len {
            memo.push(r.u8()?);
        }
        Ok(Self { version, inputs, outputs, memo, lock_time: r.u32()? })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    pub fn txid(&self) -> Hash256 {
        sha256d(&self.encode())
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout.is_null()
    }

    /// Coinbase carries its height (u64 LE) in the first 8 bytes of its field; the rest
    /// must be zero.
    pub fn new_coinbase(height: u64, outputs: Vec<TxOut>) -> Self {
        let mut field = [0u8; COINBASE_KEY_BYTES];
        field[..MAX_COINBASE_HEIGHT_BYTES].copy_from_slice(&height.to_le_bytes());
        Self { version: Self::VERSION, inputs: vec![TxIn { prevout: OutPoint::NULL, unlock: Unlock::Coinbase(field) }], outputs, memo: Vec::new(), lock_time: 0 }
    }

    pub fn coinbase_height(&self) -> Result<u64, TxError> {
        let i = self.inputs.first().ok_or(TxError::BadCoinbase)?;
        let Unlock::Coinbase(field) = &i.unlock else { return Err(TxError::BadCoinbase) };
        if !self.is_coinbase() || field[MAX_COINBASE_HEIGHT_BYTES..].iter().any(|b| *b != 0) {
            return Err(TxError::BadCoinbase);
        }
        Ok(u64::from_le_bytes(field[..MAX_COINBASE_HEIGHT_BYTES].try_into().unwrap()))
    }

    /// Context-free checks.
    pub fn check(&self) -> Result<(), TxError> {
        if self.version != Self::VERSION {
            return Err(TxError::BadVersion);
        }
        if self.inputs.is_empty() || self.outputs.is_empty() {
            return Err(TxError::Empty);
        }
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(TxError::MemoTooLarge);
        }
        if self.encode().len() > MAX_TX_BYTES {
            return Err(TxError::TxTooLarge);
        }
        let mut total: u64 = 0;
        for o in &self.outputs {
            // A coinbase may pay 0: once the subsidy is exhausted and a nonblock
            // carries no fees, it is the only valid coinbase.
            if o.value == 0 && !self.is_coinbase() {
                return Err(TxError::ZeroOutput);
            }
            if o.value > MAX_MONEY {
                return Err(TxError::AmountRange);
            }
            total = total.checked_add(o.value).ok_or(TxError::AmountRange)?;
            if total > MAX_MONEY {
                return Err(TxError::AmountRange);
            }
        }
        if self.is_coinbase() {
            return self.coinbase_height().map(|_| ());
        }
        let mut seen = std::collections::HashSet::new();
        for i in &self.inputs {
            if i.prevout.is_null() {
                return Err(TxError::NullPrevout);
            }
            match &i.unlock {
                Unlock::Coinbase(_) => return Err(TxError::NullPrevout),
                Unlock::Key { pubkey, signature } => {
                    if pubkey.len() != PUBKEY_BYTES || signature.len() != SIG_BYTES {
                        return Err(TxError::BadInputSize);
                    }
                }
                Unlock::Policy(p) => {
                    // The same rules the decoder enforces, for transactions built in memory.
                    let sigs_ok = p.sigs.len() == usize::from(p.branch.threshold)
                        && p.sigs.windows(2).all(|w| w[0].0 < w[1].0)
                        && p.sigs.iter().all(|(k, s)| usize::from(*k) < p.branch.keys.len() && s.len() == SIG_BYTES);
                    if p.branch.validate().is_err() || p.path.len() > MAX_PATH || !sigs_ok || p.branch.hashlock.is_some() != p.preimage.is_some() {
                        return Err(TxError::BadPolicySpend);
                    }
                }
            }
            if !seen.insert(i.prevout) {
                return Err(TxError::DuplicateInput);
            }
        }
        Ok(())
    }

    /// Signature hash for input `idx`, given the `amounts` of the coins every input spends.
    /// Commits to the chain id, the input index, the body without unlock data (every
    /// prevout, output, the memo and the lock time), the amount and lock of EVERY input
    /// (so a signer, even an offline one, knows the exact fee, and a lie about any input
    /// voids every signature) and, for a policy input, the branch being used.
    pub fn sighash(&self, idx: usize, chain_id: u32, amounts: &[u64]) -> Hash256 {
        self.sighash_with(&self.sighash_parts(amounts), idx, chain_id)
    }

    /// The parts of every signature hash of this transaction that are the same for all
    /// inputs. Hashing the body (up to 1 MB) once per transaction instead of once per
    /// input keeps a many-input transaction from costing its size times its inputs.
    pub fn sighash_parts(&self, amounts: &[u64]) -> SighashParts {
        let body = sha256d(&self.encode_inner(false));
        let mut spent = Vec::with_capacity(self.inputs.len() * 40);
        for (i, input) in self.inputs.iter().enumerate() {
            spent.extend_from_slice(&amounts.get(i).copied().unwrap_or(u64::MAX).to_le_bytes());
            spent.extend_from_slice(&input.claimed_lock().unwrap_or([0; 32]));
        }
        SighashParts { body, spent: sha256d(&spent) }
    }

    /// `sighash` from parts computed once with `sighash_parts`.
    pub fn sighash_with(&self, parts: &SighashParts, idx: usize, chain_id: u32) -> Hash256 {
        let SighashParts { body, spent } = *parts;
        let branch = self.inputs.get(idx).map_or([0; 32], TxIn::branch_commitment);
        let mut m = Vec::with_capacity(SIGHASH_DOMAIN.len() + 8 + 96);
        m.extend_from_slice(SIGHASH_DOMAIN);
        m.extend_from_slice(&chain_id.to_le_bytes());
        m.extend_from_slice(&(idx as u32).to_le_bytes());
        m.extend_from_slice(&body);
        m.extend_from_slice(&spent);
        m.extend_from_slice(&branch);
        sha256d(&m)
    }

    /// Sign input `idx` with `key`: a plain input gets its signature; a policy input gets
    /// this key's signature added in key order (the key must be in the branch). Returns
    /// whether a signature was placed.
    pub fn sign_input(&mut self, idx: usize, key: &Keypair, chain_id: u32, amounts: &[u64]) -> bool {
        let h = self.sighash(idx, chain_id, amounts);
        let pk = key.public();
        match &mut self.inputs[idx].unlock {
            Unlock::Key { pubkey, signature } if *pubkey == pk => {
                *signature = key.sign(&h);
                true
            }
            Unlock::Policy(p) => {
                let Some(k) = p.branch.keys.iter().position(|x| *x == pk) else { return false };
                let k = k as u8;
                if p.sigs.iter().any(|(i, _)| *i == k) {
                    return true;
                }
                let at = p.sigs.iter().position(|(i, _)| *i > k).unwrap_or(p.sigs.len());
                p.sigs.insert(at, (k, key.sign(&h)));
                true
            }
            _ => false,
        }
    }

    /// Every signature of input `idx` verifies (both halves of each hybrid signature).
    /// The caller checks separately that the input opens the spent output's lock and that
    /// its other conditions (secret, time locks) hold.
    pub fn verify_input(&self, idx: usize, chain_id: u32, amounts: &[u64]) -> bool {
        if amounts.len() != self.inputs.len() {
            return false;
        }
        self.verify_input_with(&self.sighash_parts(amounts), idx, chain_id)
    }

    /// `verify_input` with the shared parts computed once (`sighash_parts` over amounts
    /// of the right length).
    pub fn verify_input_with(&self, parts: &SighashParts, idx: usize, chain_id: u32) -> bool {
        let h = self.sighash_with(parts, idx, chain_id);
        match &self.inputs[idx].unlock {
            Unlock::Coinbase(_) => false,
            Unlock::Key { pubkey, signature } => keys::verify(pubkey, signature, &h),
            Unlock::Policy(p) => p.sigs.len() == usize::from(p.branch.threshold) && p.sigs.iter().all(|(k, s)| p.branch.keys.get(usize::from(*k)).is_some_and(|key| keys::verify(key, s, &h))),
        }
    }

    /// Hash of a 32-byte secret, as a hash lock expects it.
    pub fn hashlock_of(secret: &[u8; 32]) -> Hash256 {
        sha256(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::lock_for_pubkey;
    use crate::policy::{Branch, Policy};

    const AMOUNT: u64 = 10;

    #[test]
    fn memos_are_shown_as_plain_text_only() {
        assert_eq!(memo_text("rent, May".as_bytes()).as_deref(), Some("rent, May"));
        assert_eq!(memo_text("квартира".as_bytes()).as_deref(), Some("квартира"));
        // A direction override that would show "001" as "100", a zero-width space and a
        // byte order mark are taken out; the words stay.
        assert_eq!(memo_text("pay \u{202E}001\u{202C} now\u{200B}\u{FEFF}".as_bytes()).as_deref(), Some("pay 001 now"));
        assert_eq!(memo_text("a\u{2067}b\u{2069}".as_bytes()).as_deref(), Some("ab"));
        // Line breaks and escape codes could fake other lines: no memo at all.
        assert_eq!(memo_text(b"ok\nsent 1000 coins"), None);
        assert_eq!(memo_text(b"\x1b[2Jcleared"), None);
        assert_eq!(memo_text(&[0xff, 0xfe]), None);
    }

    fn key(n: u8) -> Keypair {
        Keypair::from_seed(&[n; 32])
    }

    fn spend(k: &Keypair, chain: u32) -> Transaction {
        let pk = k.public();
        let mut tx = Transaction {
            version: Transaction::VERSION,
            inputs: vec![TxIn::key(OutPoint { txid: [7; 32], vout: 0 }, pk.clone())],
            outputs: vec![TxOut { value: 5, lock: lock_for_pubkey(&pk) }],
            memo: b"hello".to_vec(),
            lock_time: 0,
        };
        assert!(tx.sign_input(0, k, chain, &[AMOUNT]));
        tx
    }

    fn sig(t: &mut Transaction, i: usize) -> &mut Vec<u8> {
        t.inputs[i].signature_mut().unwrap()
    }

    #[test]
    fn roundtrip_and_strict_decode() {
        let tx = spend(&key(1), 1);
        let bytes = tx.encode();
        assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(Transaction::decode(&extra), Err(DecodeError::Trailing));
        assert!(Transaction::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn what_a_hybrid_input_costs() {
        let tx = spend(&key(1), 1);
        let one_in_two_out = {
            let mut t = tx.clone();
            t.memo.clear();
            t.outputs.push(t.outputs[0]);
            t.encode().len()
        };
        // 4 + 1 + (36 + 1 kind + 3 + 2656 + 3 + 34419) + 1 + 2*40 + 1 + 4 bytes.
        assert_eq!(one_in_two_out, 4 + 1 + 36 + 1 + 3 + PUBKEY_BYTES + 3 + SIG_BYTES + 1 + 80 + 1 + 4);
        assert!(one_in_two_out > 37_000 && one_in_two_out < 37_400, "{one_in_two_out}");
    }

    #[test]
    fn the_size_cap_fits_two_dozen_inputs_and_one_byte_more_does_not() {
        let k = key(1);
        let input = |n: u32| TxIn { prevout: OutPoint { txid: [9; 32], vout: n }, unlock: Unlock::Key { pubkey: k.public(), signature: vec![0; SIG_BYTES] } };
        let mut tx = Transaction { version: Transaction::VERSION, inputs: (0..26).map(input).collect(), outputs: vec![TxOut { value: 5, lock: k.lock() }], memo: vec![], lock_time: 0 };
        assert!(tx.encode().len() < MAX_TX_BYTES, "26 inputs fit: {}", tx.encode().len());
        assert_eq!(tx.check(), Ok(()));
        tx.inputs = (0..27).map(input).collect();
        assert_eq!(tx.check(), Err(TxError::TxTooLarge));
        // Exactly at the cap: find the memo length that lands on it, then one byte more.
        tx.inputs = (0..26).map(input).collect();
        let at_cap = (0..MAX_MEMO_BYTES).rev().find(|m| {
            tx.memo = vec![1; *m];
            tx.encode().len() == MAX_TX_BYTES
        });
        assert!(at_cap.is_some(), "a memo length reaching the cap exists");
        assert_eq!(tx.check(), Ok(()), "exactly at the cap is valid");
        tx.memo.push(1);
        assert_eq!(tx.check(), Err(TxError::TxTooLarge), "one byte over is not");
    }

    #[test]
    fn lengths_are_exact_on_the_wire() {
        let tx = spend(&key(1), 1);
        type Edit = Box<dyn Fn(&mut Transaction)>;
        let edits: Vec<(&str, Edit)> = vec![
            (
                "short key",
                Box::new(|t: &mut Transaction| {
                    if let Unlock::Key { pubkey, .. } = &mut t.inputs[0].unlock {
                        pubkey.pop();
                    }
                }),
            ),
            ("long signature", Box::new(|t: &mut Transaction| sig(t, 0).push(0))),
            (
                "short signature",
                Box::new(|t: &mut Transaction| {
                    sig(t, 0).pop();
                }),
            ),
            ("empty signature", Box::new(|t: &mut Transaction| sig(t, 0).clear())),
        ];
        for (what, f) in edits {
            let mut t = tx.clone();
            f(&mut t);
            assert!(Transaction::decode(&t.encode()).is_err(), "{what} must not decode");
            assert_eq!(t.check(), Err(TxError::BadInputSize), "{what} must not pass check");
        }
        // A coinbase has one form only: kind 0 and a 32-byte field; other kinds need a prevout.
        let cb = Transaction::new_coinbase(3, vec![TxOut { value: 1, lock: [1; 32] }]);
        assert_eq!(Transaction::decode(&cb.encode()).unwrap(), cb);
        let mut wrong_kind = cb.encode();
        wrong_kind[4 + 1 + 36] = KIND_KEY;
        assert!(Transaction::decode(&wrong_kind).is_err());
        let mut key_as_coinbase = tx.encode();
        key_as_coinbase[4 + 1 + 36] = KIND_COINBASE;
        assert!(Transaction::decode(&key_as_coinbase).is_err());
    }

    #[test]
    fn signature_is_chain_bound_and_tamper_proof() {
        let tx = spend(&key(1), 1);
        assert!(tx.verify_input(0, 1, &[AMOUNT]));
        assert!(!tx.verify_input(0, 2, &[AMOUNT])); // replay on another chain fails
        let mut t = tx.clone();
        t.outputs[0].value = 6;
        assert!(!t.verify_input(0, 1, &[AMOUNT]));
    }

    #[test]
    fn signatures_commit_to_the_amount_of_every_input() {
        // An offline signer is told the amounts; a lie about any of them voids the signatures,
        // so the fee it was shown is the fee it pays.
        let tx = spend(&key(1), 1);
        assert!(!tx.verify_input(0, 1, &[AMOUNT + 1]));
        assert!(!tx.verify_input(0, 1, &[]));
        let k2 = key(2);
        let mut two = tx.clone();
        two.inputs.push(TxIn::key(OutPoint { txid: [8; 32], vout: 1 }, k2.public()));
        two.sign_input(0, &key(1), 1, &[AMOUNT, 3]);
        two.sign_input(1, &k2, 1, &[AMOUNT, 3]);
        assert!(two.verify_input(0, 1, &[AMOUNT, 3]) && two.verify_input(1, 1, &[AMOUNT, 3]));
        assert!(!two.verify_input(0, 1, &[AMOUNT, 4]), "the OTHER input's amount is covered too");
    }

    #[test]
    fn each_half_alone_is_not_enough() {
        let tx = spend(&key(1), 1);
        let mut other = spend(&key(2), 1);
        // ML-DSA half genuine, SLH-DSA half zeroed (what an attacker who only broke lattices could not fix).
        let mut t = tx.clone();
        for b in &mut sig(&mut t, 0)[crate::keys::MLDSA_SIG_BYTES..] {
            *b = 0;
        }
        assert!(!t.verify_input(0, 1, &[AMOUNT]));
        // SLH-DSA half genuine, ML-DSA half zeroed (a hash-signature break the other way round).
        let mut t = tx.clone();
        for b in &mut sig(&mut t, 0)[..crate::keys::MLDSA_SIG_BYTES] {
            *b = 0;
        }
        assert!(!t.verify_input(0, 1, &[AMOUNT]));
        // A valid signature of someone else's transaction does not transplant.
        let mut t = tx.clone();
        *sig(&mut t, 0) = sig(&mut other, 0).clone();
        assert!(!t.verify_input(0, 1, &[AMOUNT]));
    }

    #[test]
    fn memo_is_signed_and_bounded() {
        let mut tx = spend(&key(1), 1);
        tx.memo = b"changed".to_vec();
        assert!(!tx.verify_input(0, 1, &[AMOUNT])); // memo is covered by the signature
        let mut tx = spend(&key(1), 1);
        tx.memo = vec![b'x'; MAX_MEMO_BYTES + 1];
        assert_eq!(tx.check(), Err(TxError::MemoTooLarge));
        let mut bytes = spend(&key(1), 1).encode();
        let n = bytes.len();
        // forge a memo length of 70 000 (> 64 KiB) right before lock_time
        bytes.splice(n - 4 - 5 - 1..n - 4, [0xfe, 0x70, 0x11, 0x01, 0x00]);
        assert!(Transaction::decode(&bytes).is_err());
    }

    #[test]
    fn zero_value_is_allowed_only_in_a_coinbase() {
        let cb = Transaction::new_coinbase(5, vec![TxOut { value: 0, lock: [1; 32] }]);
        assert_eq!(cb.check(), Ok(()));
        let mut tx = spend(&key(1), 1);
        tx.outputs[0].value = 0;
        assert_eq!(tx.check(), Err(TxError::ZeroOutput));
    }

    #[test]
    fn image_sized_memos_are_valid_and_survive_encoding() {
        for size in [2_000usize, 20_000, MAX_MEMO_BYTES] {
            let mut tx = spend(&key(1), 1);
            tx.memo = (0..size).map(|i| (i % 251) as u8).collect(); // raw bytes, e.g. WebP
            tx.sign_input(0, &key(1), 1, &[AMOUNT]);
            assert_eq!(tx.check(), Ok(()), "{size}");
            assert_eq!(Transaction::decode(&tx.encode()).unwrap(), tx);
            assert!(tx.verify_input(0, 1, &[AMOUNT]));
        }
    }

    #[test]
    fn check_rules() {
        let mut tx = spend(&key(1), 1);
        tx.outputs[0].value = 0;
        assert_eq!(tx.check(), Err(TxError::ZeroOutput));
        let mut tx = spend(&key(1), 1);
        tx.inputs.push(tx.inputs[0].clone());
        assert_eq!(tx.check(), Err(TxError::DuplicateInput));
        let mut tx = spend(&key(1), 1);
        tx.outputs[0].value = MAX_MONEY + 1;
        assert_eq!(tx.check(), Err(TxError::AmountRange));
        let mut tx = spend(&key(1), 1);
        tx.version = 2;
        assert_eq!(tx.check(), Err(TxError::BadVersion), "the old format is gone");
    }

    #[test]
    fn hostile_counts_do_not_allocate() {
        // version + varint claiming 2^32 inputs with no data behind it
        let mut b = Transaction::VERSION.to_le_bytes().to_vec();
        b.extend_from_slice(&[0xfe, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(Transaction::decode(&b), Err(DecodeError::TooLarge));
    }

    // ───────────── policy inputs ─────────────

    fn multisig_tx(policy: &Policy, branch: usize, signers: &[&Keypair]) -> Transaction {
        let mut tx = Transaction {
            version: Transaction::VERSION,
            inputs: vec![TxIn::policy(OutPoint { txid: [5; 32], vout: 0 }, PolicySpend { branch: policy.branches[branch].clone(), path: policy.path(branch), sigs: vec![], preimage: None })],
            outputs: vec![TxOut { value: 9, lock: [4; 32] }],
            memo: vec![],
            lock_time: 0,
        };
        for k in signers {
            assert!(tx.sign_input(0, k, 1, &[AMOUNT]));
        }
        tx
    }

    #[test]
    fn two_of_three_needs_exactly_two_valid_signatures_from_the_branch() {
        let (a, b, c, d) = (key(1), key(2), key(3), key(4));
        let p = Policy::new(vec![Branch::multisig(2, vec![a.public(), b.public(), c.public()])]).unwrap();
        // Any two, signing in any order, give the same canonical input.
        let tx = multisig_tx(&p, 0, &[&c, &a]);
        assert_eq!(tx.check(), Ok(()));
        assert!(tx.verify_input(0, 1, &[AMOUNT]));
        assert_eq!(tx.inputs[0].claimed_lock(), Some(p.lock()));
        assert_eq!(Transaction::decode(&tx.encode()).unwrap(), tx);
        // One signature is not enough; an outsider's key cannot sign at all.
        let one = multisig_tx(&p, 0, &[&a]);
        assert_eq!(one.check(), Err(TxError::BadPolicySpend));
        assert!(!one.verify_input(0, 1, &[AMOUNT]));
        let mut outsider = multisig_tx(&p, 0, &[]);
        assert!(!outsider.sign_input(0, &d, 1, &[AMOUNT]));
        // Two genuine signatures under each other's key index fail.
        let mut moved = tx.clone();
        if let Unlock::Policy(ps) = &mut moved.inputs[0].unlock {
            let first = ps.sigs[0].1.clone();
            ps.sigs[0].1 = ps.sigs[1].1.clone();
            ps.sigs[1].1 = first;
        }
        assert!(!moved.verify_input(0, 1, &[AMOUNT]));
    }

    #[test]
    fn a_signature_for_one_branch_does_not_open_another_with_the_same_key() {
        let a = key(1);
        // Branch 0: `a` alone after height 1000. Branch 1: `a` with no time lock... but it is
        // the same key, so the branch must be part of what is signed.
        let p = Policy::new(vec![Branch::single(a.public()).with_after(1_000), Branch::single(a.public()).with_older(5)]).unwrap();
        let signed0 = multisig_tx(&p, 0, &[&a]);
        let mut moved = multisig_tx(&p, 1, &[]);
        if let (Unlock::Policy(dst), Unlock::Policy(src)) = (&mut moved.inputs[0].unlock, &signed0.inputs[0].unlock) {
            dst.sigs = src.sigs.clone();
        }
        assert_eq!(moved.check(), Ok(()));
        assert!(!moved.verify_input(0, 1, &[AMOUNT]));
    }

    #[test]
    fn spend_conditions_lock_secret_and_time() {
        let (a, b) = (key(1), key(2));
        let secret = [42u8; 32];
        let p = Policy::htlc(Transaction::hashlock_of(&secret), a.public(), b.public(), 500).unwrap();
        let claim = TxIn::policy(OutPoint { txid: [1; 32], vout: 0 }, PolicySpend { branch: p.branches[0].clone(), path: p.path(0), sigs: vec![], preimage: Some(secret) });
        assert_eq!(claim.check_spend(&p.lock(), 10, 11, 0), Ok(()));
        assert_eq!(claim.check_spend(&[0; 32], 10, 11, 0), Err(SpendError::WrongLock));
        let wrong = TxIn::policy(claim.prevout, PolicySpend { branch: p.branches[0].clone(), path: p.path(0), sigs: vec![], preimage: Some([1; 32]) });
        assert_eq!(wrong.check_spend(&p.lock(), 10, 11, 0), Err(SpendError::BadPreimage));
        let refund = TxIn::policy(claim.prevout, PolicySpend { branch: p.branches[1].clone(), path: p.path(1), sigs: vec![], preimage: None });
        assert_eq!(refund.check_spend(&p.lock(), 10, 499, 0), Err(SpendError::TimeLocked));
        assert_eq!(refund.check_spend(&p.lock(), 10, 500, 0), Ok(()));
        // Relative lock: the coin must be `older` nonblocks deep.
        let vault = Policy::new(vec![Branch::single(a.public()).with_older(6)]).unwrap();
        let v = TxIn::policy(claim.prevout, PolicySpend { branch: vault.branches[0].clone(), path: vault.path(0), sigs: vec![], preimage: None });
        assert_eq!(v.check_spend(&vault.lock(), 100, 105, 0), Err(SpendError::TimeLocked));
        assert_eq!(v.check_spend(&vault.lock(), 100, 106, 0), Ok(()));
    }

    #[test]
    fn time_based_lock_times_follow_the_median_time() {
        let t = crate::policy::LOCKTIME_THRESHOLD + 1_000;
        assert!(!is_final(t, u64::MAX, u64::from(t) - 1));
        assert!(is_final(t, 0, u64::from(t)));
        assert!(is_final(10, 10, 0) && !is_final(11, 10, u64::MAX));
    }
}
