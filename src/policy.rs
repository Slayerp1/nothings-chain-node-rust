//! Spending policies: multisig, hash locks and time locks without a script language.
//!
//! A policy is a list of up to `MAX_BRANCHES` alternative **branches**; any one of them can
//! spend. A branch asks for
//! * `threshold` signatures from its `keys` (1..=15 hybrid ML-DSA-87 + SLH-DSA keys),
//! * optionally the 32-byte secret whose SHA-256 is `hashlock` (atomic swaps, HTLCs),
//! * optionally an absolute time lock `after` (a height, or a Unix time from
//!   `LOCKTIME_THRESHOLD` on, compared with the median time past),
//! * optionally a relative time lock `older`: the coin must be that many nonblocks deep.
//!
//! The output's lock is a Merkle root over the branch hashes. Spending reveals only the
//! branch used and the sibling hashes on its path, so the keys of the other branches are
//! never published: an attacker who could one day break a signature scheme cannot even
//! see them. Every key is hybrid, so a signature needs both ML-DSA and SLH-DSA to be
//! broken before it can be forged.
//!
//! Everything has exactly one encoding: keys strictly ascending, signatures in key order
//! and exactly `threshold` of them, the path no longer than needed for `MAX_BRANCHES`.
//! A plain single-key address keeps its own lock (`keys::lock_for_pubkey`) and input form.

use crate::codec::{DecodeError, Reader, write_varint};
use crate::hash::{Hash256, sha256};
use crate::keys::{PUBKEY_BYTES, SIG_BYTES};

/// Most keys in one branch (as Bitcoin's standard multisig).
pub const MAX_KEYS: usize = 15;
/// Most branches in one policy; a spend reveals at most `MAX_PATH` sibling hashes.
pub const MAX_BRANCHES: usize = 16;
pub const MAX_PATH: usize = 4;
/// Longest relative lock: about 2 years of nonblocks at 10 minutes.
pub const MAX_OLDER: u32 = 105_120;
/// Lock values from here on are Unix times, below it nonblock heights (as in Bitcoin).
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;

const BRANCH_DOMAIN: &[u8] = b"nothings/policy/branch/v1";
const NODE_DOMAIN: &[u8] = b"nothings/policy/node/v1";
const LOCK_DOMAIN: &[u8] = b"nothings/policy/lock/v1";

/// Is a lock value reached by a nonblock at `height` whose parent's median time past is `mtp`?
/// 0 means no lock.
pub fn lock_reached(lock: u32, height: u64, mtp: u64) -> bool {
    if lock < LOCKTIME_THRESHOLD { u64::from(lock) <= height } else { u64::from(lock) <= mtp }
}

/// One way to spend.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Branch {
    pub threshold: u8,
    /// Hybrid public keys (`PUBKEY_BYTES` each), strictly ascending.
    pub keys: Vec<Vec<u8>>,
    /// SHA-256 of a 32-byte secret the spender must reveal.
    pub hashlock: Option<Hash256>,
    /// Absolute lock (0 = none): a height, or a Unix time from `LOCKTIME_THRESHOLD` on.
    pub after: u32,
    /// Relative lock in nonblocks (0 = none): how deep the spent coin must be.
    pub older: u32,
}

impl Branch {
    /// `threshold` of `keys` (sorted here), no other condition.
    pub fn multisig(threshold: u8, mut keys: Vec<Vec<u8>>) -> Branch {
        keys.sort();
        keys.dedup();
        Branch { threshold, keys, hashlock: None, after: 0, older: 0 }
    }

    pub fn single(key: Vec<u8>) -> Branch {
        Branch::multisig(1, vec![key])
    }

    pub fn with_hashlock(mut self, hash: Hash256) -> Branch {
        self.hashlock = Some(hash);
        self
    }

    pub fn with_after(mut self, after: u32) -> Branch {
        self.after = after;
        self
    }

    pub fn with_older(mut self, older: u32) -> Branch {
        self.older = older;
        self
    }

    /// Structural rules; a branch that breaks them can never be spent, so wallets refuse
    /// to build one and the decoder refuses to read one.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let n = self.keys.len();
        if n == 0 || n > MAX_KEYS || self.threshold == 0 || usize::from(self.threshold) > n || self.older > MAX_OLDER {
            return Err(DecodeError::NonCanonical);
        }
        if self.keys.iter().any(|k| k.len() != PUBKEY_BYTES) || self.keys.windows(2).any(|w| w[0] >= w[1]) {
            return Err(DecodeError::NonCanonical);
        }
        Ok(())
    }

    pub fn write(&self, o: &mut Vec<u8>) {
        o.push(self.threshold);
        o.push(self.keys.len() as u8);
        for k in &self.keys {
            o.extend_from_slice(k);
        }
        match &self.hashlock {
            Some(h) => {
                o.push(1);
                o.extend_from_slice(h);
            }
            None => o.push(0),
        }
        o.extend_from_slice(&self.after.to_le_bytes());
        o.extend_from_slice(&self.older.to_le_bytes());
    }

    pub fn read(r: &mut Reader) -> Result<Branch, DecodeError> {
        let threshold = r.u8()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_KEYS || n * PUBKEY_BYTES > r.remaining() {
            return Err(DecodeError::TooLarge);
        }
        let mut keys = crate::codec::prealloc(n);
        for _ in 0..n {
            keys.push(r.bytes(PUBKEY_BYTES)?);
        }
        let hashlock = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(DecodeError::NonCanonical),
        };
        let b = Branch { threshold, keys, hashlock, after: r.u32()?, older: r.u32()? };
        b.validate()?;
        Ok(b)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        self.write(&mut o);
        o
    }

    /// Leaf of the policy tree.
    pub fn hash(&self) -> Hash256 {
        let mut m = BRANCH_DOMAIN.to_vec();
        self.write(&mut m);
        sha256(&m)
    }
}

/// Parent of two tree nodes. The pair is sorted, so a path needs no left/right bits.
fn node(a: &Hash256, b: &Hash256) -> Hash256 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut m = Vec::with_capacity(NODE_DOMAIN.len() + 64);
    m.extend_from_slice(NODE_DOMAIN);
    m.extend_from_slice(lo);
    m.extend_from_slice(hi);
    sha256(&m)
}

/// The lock a branch spends from, given its sibling path.
pub fn lock_from_path(branch_hash: &Hash256, path: &[Hash256]) -> Hash256 {
    let root = path.iter().fold(*branch_hash, |h, s| node(&h, s));
    let mut m = LOCK_DOMAIN.to_vec();
    m.extend_from_slice(&root);
    sha256(&m)
}

/// Several branches, any of which can spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub branches: Vec<Branch>,
}

impl Policy {
    pub fn new(branches: Vec<Branch>) -> Result<Policy, DecodeError> {
        if branches.is_empty() || branches.len() > MAX_BRANCHES {
            return Err(DecodeError::NonCanonical);
        }
        for b in &branches {
            b.validate()?;
        }
        Ok(Policy { branches })
    }

    /// Hashes level by level: leaves, then parents of pairs (an odd one is promoted).
    fn levels(&self) -> Vec<Vec<Hash256>> {
        let mut levels = vec![self.branches.iter().map(Branch::hash).collect::<Vec<_>>()];
        while levels.last().expect("one level").len() > 1 {
            let prev = levels.last().expect("one level");
            let next = prev.chunks(2).map(|c| if c.len() == 2 { node(&c[0], &c[1]) } else { c[0] }).collect();
            levels.push(next);
        }
        levels
    }

    pub fn lock(&self) -> Hash256 {
        lock_from_path(&self.branches[0].hash(), &self.path(0))
    }

    /// Sibling hashes from branch `index` up to the root.
    pub fn path(&self, index: usize) -> Vec<Hash256> {
        let levels = self.levels();
        let mut out = Vec::new();
        let mut i = index;
        for level in &levels[..levels.len() - 1] {
            let sib = i ^ 1;
            if sib < level.len() {
                out.push(level[sib]);
            }
            i /= 2;
        }
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        write_varint(&mut o, self.branches.len() as u64);
        for b in &self.branches {
            b.write(&mut o);
        }
        o
    }

    pub fn decode(bytes: &[u8]) -> Result<Policy, DecodeError> {
        let mut r = Reader::new(bytes);
        let n = r.count(2 + PUBKEY_BYTES + 9)?;
        let mut branches = crate::codec::prealloc(n);
        for _ in 0..n {
            branches.push(Branch::read(&mut r)?);
        }
        r.finish()?;
        Policy::new(branches)
    }

    /// A hash-time-locked contract: `receiver` takes the coins with the secret behind `hash`;
    /// after `timeout` (a height or a Unix time) `refund` takes them back.
    pub fn htlc(hash: Hash256, receiver: Vec<u8>, refund: Vec<u8>, timeout: u32) -> Result<Policy, DecodeError> {
        Policy::new(vec![Branch::single(receiver).with_hashlock(hash), Branch::single(refund).with_after(timeout)])
    }
}

/// What a policy input carries: the branch used, its path, the signatures (by key index,
/// ascending, exactly `threshold`), and the secret if the branch has a hash lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySpend {
    pub branch: Branch,
    pub path: Vec<Hash256>,
    pub sigs: Vec<(u8, Vec<u8>)>,
    pub preimage: Option<[u8; 32]>,
}

impl PolicySpend {
    pub fn lock(&self) -> Hash256 {
        lock_from_path(&self.branch.hash(), &self.path)
    }

    /// Does the secret open the hash lock (or is there none)?
    pub fn preimage_ok(&self) -> bool {
        match (&self.branch.hashlock, &self.preimage) {
            (None, None) => true,
            (Some(h), Some(p)) => sha256(p) == *h,
            _ => false,
        }
    }

    pub fn write(&self, o: &mut Vec<u8>) {
        self.branch.write(o);
        o.push(self.path.len() as u8);
        for h in &self.path {
            o.extend_from_slice(h);
        }
        for (i, s) in &self.sigs {
            o.push(*i);
            o.extend_from_slice(s);
        }
        if let Some(p) = &self.preimage {
            o.extend_from_slice(p);
        }
    }

    /// Without the signatures: what the input looks like before anyone signs (for sizing).
    pub fn read(r: &mut Reader) -> Result<PolicySpend, DecodeError> {
        let branch = Branch::read(r)?;
        let n = usize::from(r.u8()?);
        if n > MAX_PATH {
            return Err(DecodeError::TooLarge);
        }
        let mut path = crate::codec::prealloc(n);
        for _ in 0..n {
            path.push(r.array()?);
        }
        let m = usize::from(branch.threshold);
        let mut sigs = crate::codec::prealloc(m);
        for _ in 0..m {
            let i = r.u8()?;
            if usize::from(i) >= branch.keys.len() || sigs.last().is_some_and(|(prev, _)| *prev >= i) {
                return Err(DecodeError::NonCanonical);
            }
            sigs.push((i, r.bytes(SIG_BYTES)?));
        }
        let preimage = if branch.hashlock.is_some() { Some(r.array()?) } else { None };
        Ok(PolicySpend { branch, path, sigs, preimage })
    }

    /// Size of the encoded spend once it carries `threshold` signatures.
    pub fn signed_len(branch: &Branch, path_len: usize) -> usize {
        branch.encode().len() + 1 + 32 * path_len + usize::from(branch.threshold) * (1 + SIG_BYTES) + if branch.hashlock.is_some() { 32 } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;

    fn pk(n: u8) -> Vec<u8> {
        Keypair::from_seed(&[n; 32]).public()
    }

    #[test]
    fn every_branch_path_leads_to_the_same_lock() {
        for n in 1..=MAX_BRANCHES {
            let p = Policy::new((0..n).map(|i| Branch::single(pk(i as u8)).with_after(i as u32)).collect()).unwrap();
            let lock = p.lock();
            for i in 0..n {
                let path = p.path(i);
                assert!(path.len() <= MAX_PATH);
                assert_eq!(lock_from_path(&p.branches[i].hash(), &path), lock, "{n} branches, branch {i}");
            }
        }
    }

    #[test]
    fn the_lock_commits_to_every_detail_of_every_branch() {
        let base = Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(3)]), Branch::single(pk(4)).with_after(100)]).unwrap();
        let variants = [
            Policy::new(vec![Branch::multisig(1, vec![pk(1), pk(2), pk(3)]), Branch::single(pk(4)).with_after(100)]).unwrap(),
            Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(5)]), Branch::single(pk(4)).with_after(100)]).unwrap(),
            Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(3)]), Branch::single(pk(4)).with_after(101)]).unwrap(),
            Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(3)]), Branch::single(pk(4)).with_older(100)]).unwrap(),
            Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(3)]), Branch::single(pk(4)).with_after(100).with_hashlock([1; 32])]).unwrap(),
            Policy::new(vec![Branch::multisig(2, vec![pk(1), pk(2), pk(3)])]).unwrap(),
        ];
        for v in variants {
            assert_ne!(v.lock(), base.lock());
        }
        // A plain key's lock is a different kind: never equal to a one-branch policy's.
        assert_ne!(Policy::new(vec![Branch::single(pk(1))]).unwrap().lock(), crate::keys::lock_for_pubkey(&pk(1)));
    }

    #[test]
    fn structure_rules_and_a_single_encoding() {
        assert!(Branch::multisig(0, vec![pk(1)]).validate().is_err());
        assert!(Branch::multisig(3, vec![pk(1), pk(2)]).validate().is_err());
        assert!(Branch::single(pk(1)).with_older(MAX_OLDER + 1).validate().is_err());
        let mut unsorted = Branch::multisig(1, vec![pk(1), pk(2)]);
        unsorted.keys.reverse();
        assert!(unsorted.validate().is_err());
        let mut dup = Branch::single(pk(1));
        dup.keys.push(pk(1));
        assert!(dup.validate().is_err());
        assert!(Policy::new(vec![]).is_err());
        assert!(Policy::new(vec![Branch::single(pk(1)); MAX_BRANCHES + 1]).is_err());

        let p = Policy::htlc([3; 32], pk(1), pk(2), 1_000).unwrap();
        assert_eq!(Policy::decode(&p.encode()).unwrap(), p);
        let mut bad = p.encode();
        let flag = 1 + 2 + PUBKEY_BYTES; // varint count, threshold, key count, key: the hashlock flag
        assert_eq!(bad[flag], 1);
        bad[flag] = 2;
        assert!(Policy::decode(&bad).is_err());
    }

    #[test]
    fn a_spend_reads_back_and_refuses_unordered_or_extra_signatures() {
        let branch = Branch::multisig(2, vec![pk(1), pk(2), pk(3)]);
        let spend = PolicySpend { branch: branch.clone(), path: vec![[9; 32]], sigs: vec![(0, vec![1; SIG_BYTES]), (2, vec![2; SIG_BYTES])], preimage: None };
        let mut o = Vec::new();
        spend.write(&mut o);
        assert_eq!(o.len(), PolicySpend::signed_len(&branch, 1));
        let mut r = Reader::new(&o);
        assert_eq!(PolicySpend::read(&mut r).unwrap(), spend);
        r.finish().unwrap();

        let swapped = PolicySpend { sigs: vec![(2, vec![2; SIG_BYTES]), (0, vec![1; SIG_BYTES])], ..spend.clone() };
        let mut o = Vec::new();
        swapped.write(&mut o);
        assert_eq!(PolicySpend::read(&mut Reader::new(&o)), Err(DecodeError::NonCanonical));
        let out_of_range = PolicySpend { sigs: vec![(0, vec![1; SIG_BYTES]), (3, vec![2; SIG_BYTES])], ..spend };
        let mut o = Vec::new();
        out_of_range.write(&mut o);
        assert_eq!(PolicySpend::read(&mut Reader::new(&o)), Err(DecodeError::NonCanonical));
    }

    #[test]
    fn the_secret_must_match_the_hash_lock() {
        let secret = [7u8; 32];
        let b = Branch::single(pk(1)).with_hashlock(sha256(&secret));
        let ok = PolicySpend { branch: b.clone(), path: vec![], sigs: vec![], preimage: Some(secret) };
        assert!(ok.preimage_ok());
        assert!(!PolicySpend { preimage: Some([8; 32]), ..ok.clone() }.preimage_ok());
        assert!(!PolicySpend { preimage: None, ..ok }.preimage_ok());
    }

    #[test]
    fn time_locks_switch_from_heights_to_times_at_the_threshold() {
        assert!(lock_reached(0, 0, 0));
        assert!(lock_reached(100, 100, 0));
        assert!(!lock_reached(101, 100, u64::MAX));
        assert!(!lock_reached(LOCKTIME_THRESHOLD, u64::MAX, u64::from(LOCKTIME_THRESHOLD) - 1));
        assert!(lock_reached(LOCKTIME_THRESHOLD, 0, u64::from(LOCKTIME_THRESHOLD)));
    }
}
