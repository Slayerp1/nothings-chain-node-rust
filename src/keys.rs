//! Hybrid signature keys: Ed25519 AND ML-DSA-44 (FIPS 204).
//!
//! Every spend is signed twice over the same hash and **both** signatures must verify.
//! Ed25519 is the classical safety net (a flaw in a new lattice scheme must not be
//! enough to steal coins); ML-DSA-44 is the post-quantum one (a quantum computer that
//! breaks Ed25519 is not enough either). The output lock commits to both public keys,
//! so neither half can be swapped out after the fact.
//!
//! Cost, measured in the tests: a public key is 1 344 bytes and a signature 2 484, so
//! one input is about 3.9 KB (it was 132 bytes with Ed25519 alone).

use crate::hash::{Hash256, sha256};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_44::{self, MLDSA44KeyPair, MLDSA44Signature, MLDSA44VerificationKey};

pub const ED_PUB_BYTES: usize = 32;
pub const ED_SIG_BYTES: usize = 64;
/// ML-DSA-44 verification key and signature sizes (FIPS 204, Table 2).
pub const PQ_PUB_BYTES: usize = 1312;
pub const PQ_SIG_BYTES: usize = 2420;
pub const PUBKEY_BYTES: usize = ED_PUB_BYTES + PQ_PUB_BYTES;
pub const SIG_BYTES: usize = ED_SIG_BYTES + PQ_SIG_BYTES;

const LOCK_DOMAIN: &[u8] = b"nothings/lock/v2";
const SEED_ED_DOMAIN: &[u8] = b"nothings/key-seed/ed25519/v2";
const SEED_PQ_DOMAIN: &[u8] = b"nothings/key-seed/ml-dsa-44/v2";
/// ML-DSA context string: a signature made for another purpose never verifies here.
const PQ_CONTEXT: &[u8] = b"nothings/tx/v2";

/// The lock an output carries for the owner of `pubkey` (Ed25519 key followed by the ML-DSA key).
pub fn lock_for_pubkey(pubkey: &[u8]) -> Hash256 {
    let mut m = Vec::with_capacity(LOCK_DOMAIN.len() + pubkey.len());
    m.extend_from_slice(LOCK_DOMAIN);
    m.extend_from_slice(pubkey);
    sha256(&m)
}

/// Check both signatures of `sig` (Ed25519 then ML-DSA) over `msg` against `pubkey`.
/// Lengths must be exact; anything else is false before any cryptography runs.
pub fn verify(pubkey: &[u8], sig: &[u8], msg: &Hash256) -> bool {
    if pubkey.len() != PUBKEY_BYTES || sig.len() != SIG_BYTES {
        return false;
    }
    let (ed_pk, pq_pk) = pubkey.split_at(ED_PUB_BYTES);
    let (ed_sig, pq_sig) = sig.split_at(ED_SIG_BYTES);
    let Ok(ed_pk) = <[u8; ED_PUB_BYTES]>::try_from(ed_pk) else { return false };
    let Ok(vk) = VerifyingKey::from_bytes(&ed_pk) else { return false };
    let Ok(ed_sig) = <[u8; ED_SIG_BYTES]>::try_from(ed_sig) else { return false };
    if vk.verify_strict(msg, &Signature::from_bytes(&ed_sig)).is_err() {
        return false;
    }
    let (Ok(pq_pk), Ok(pq_sig)) = (<[u8; PQ_PUB_BYTES]>::try_from(pq_pk), <[u8; PQ_SIG_BYTES]>::try_from(pq_sig)) else { return false };
    ml_dsa_44::verify(&MLDSA44VerificationKey::new(pq_pk), msg, PQ_CONTEXT, &MLDSA44Signature::new(pq_sig)).is_ok()
}

pub struct Keypair {
    ed: SigningKey,
    pq: MLDSA44KeyPair,
}

impl Keypair {
    /// Both keys from one 32-byte secret, each through its own domain-separated hash.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let derive = |domain: &[u8]| {
            let mut m = domain.to_vec();
            m.extend_from_slice(seed);
            sha256(&m)
        };
        Self { ed: SigningKey::from_bytes(&derive(SEED_ED_DOMAIN)), pq: ml_dsa_44::generate_key_pair(derive(SEED_PQ_DOMAIN)) }
    }

    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("operating system randomness");
        Self::from_seed(&seed)
    }

    /// Ed25519 key then ML-DSA key (`PUBKEY_BYTES` in all).
    pub fn public(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(PUBKEY_BYTES);
        o.extend_from_slice(&self.ed.verifying_key().to_bytes());
        o.extend_from_slice(self.pq.verification_key.as_ref());
        o
    }

    pub fn lock(&self) -> Hash256 {
        lock_for_pubkey(&self.public())
    }

    /// Both signatures over `msg` (`SIG_BYTES`). ML-DSA signs deterministically
    /// (the all-zero randomness FIPS 204 allows), so signing the same data twice gives the same
    /// bytes and a transaction's id does not change under re-signing.
    pub fn sign(&self, msg: &Hash256) -> Vec<u8> {
        let mut o = Vec::with_capacity(SIG_BYTES);
        o.extend_from_slice(&self.ed.sign(msg).to_bytes());
        let pq = ml_dsa_44::sign(&self.pq.signing_key, msg, PQ_CONTEXT, [0u8; 32]).expect("context is short enough");
        o.extend_from_slice(pq.as_ref());
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_library() {
        let kp = Keypair::from_seed(&[1; 32]);
        assert_eq!(kp.pq.verification_key.as_ref().len(), PQ_PUB_BYTES);
        assert_eq!(kp.public().len(), PUBKEY_BYTES);
        assert_eq!(kp.sign(&[0; 32]).len(), SIG_BYTES);
        assert_eq!((PUBKEY_BYTES, SIG_BYTES), (1344, 2484));
    }

    #[test]
    fn a_valid_pair_verifies_and_a_wrong_message_does_not() {
        let kp = Keypair::from_seed(&[2; 32]);
        let msg = sha256(b"pay");
        let sig = kp.sign(&msg);
        assert!(verify(&kp.public(), &sig, &msg));
        assert!(!verify(&kp.public(), &sig, &sha256(b"pay more")));
        assert_eq!(kp.sign(&msg), sig, "deterministic");
    }

    #[test]
    fn both_halves_are_needed() {
        let (a, b) = (Keypair::from_seed(&[3; 32]), Keypair::from_seed(&[4; 32]));
        let msg = sha256(b"m");
        let (sa, sb) = (a.sign(&msg), b.sign(&msg));
        // Ed25519 half from the right key, ML-DSA half from another key: rejected.
        let mut franken = sa[..ED_SIG_BYTES].to_vec();
        franken.extend_from_slice(&sb[ED_SIG_BYTES..]);
        assert!(!verify(&a.public(), &franken, &msg));
        // And the other way round.
        let mut franken = sb[..ED_SIG_BYTES].to_vec();
        franken.extend_from_slice(&sa[ED_SIG_BYTES..]);
        assert!(!verify(&a.public(), &franken, &msg));
        // A signature checked against a public key whose halves come from two owners.
        let mut mixed = a.public()[..ED_PUB_BYTES].to_vec();
        mixed.extend_from_slice(&b.public()[ED_PUB_BYTES..]);
        assert!(!verify(&mixed, &sa, &msg));
        assert_ne!(lock_for_pubkey(&mixed), a.lock(), "the lock commits to both halves");
        assert_ne!(lock_for_pubkey(&mixed), b.lock());
    }

    #[test]
    fn every_flipped_signature_byte_is_rejected_including_the_hint_tail() {
        let kp = Keypair::from_seed(&[5; 32]);
        let msg = sha256(b"malleability");
        let sig = kp.sign(&msg);
        // Every Ed25519 byte, a spread through the ML-DSA body, and every byte of its last 100 (hint section).
        let mut idx: Vec<usize> = (0..ED_SIG_BYTES).collect();
        idx.extend((ED_SIG_BYTES..SIG_BYTES - 100).step_by(37));
        idx.extend(SIG_BYTES - 100..SIG_BYTES);
        for i in idx {
            let mut bad = sig.clone();
            bad[i] ^= 0x01;
            assert!(!verify(&kp.public(), &bad, &msg), "flipping byte {i} must invalidate the signature");
        }
        assert!(!verify(&kp.public(), &sig[..SIG_BYTES - 1], &msg));
        let mut long = sig.clone();
        long.push(0);
        assert!(!verify(&kp.public(), &long, &msg), "no slack bytes");
    }

    #[test]
    fn known_answer_and_every_backend_agrees() {
        let kp = Keypair::from_seed(&[9; 32]);
        let msg = sha256(b"known answer");
        let sig = kp.sign(&msg);
        // Pin the exact bytes: consensus must not drift with a library update or a CPU feature.
        assert_eq!(hex(&sha256(&kp.public())), KAT_PUB);
        assert_eq!(hex(&sha256(&sig)), KAT_SIG);
        let vk = MLDSA44VerificationKey::new(kp.public()[ED_PUB_BYTES..].try_into().unwrap());
        let s = MLDSA44Signature::new(sig[ED_SIG_BYTES..].try_into().unwrap());
        assert!(ml_dsa_44::portable::verify(&vk, &msg, PQ_CONTEXT, &s).is_ok());
        #[cfg(target_arch = "aarch64")]
        assert!(ml_dsa_44::neon::verify(&vk, &msg, PQ_CONTEXT, &s).is_ok());
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            eprintln!("AVX2 backend exercised");
            assert!(ml_dsa_44::avx2::verify(&vk, &msg, PQ_CONTEXT, &s).is_ok());
        }
        // The portable backend must agree on keys and signatures byte for byte.
        let portable_kp = ml_dsa_44::portable::generate_key_pair(derive_pq_seed(&[9; 32]));
        assert_eq!(portable_kp.verification_key.as_ref(), &kp.public()[ED_PUB_BYTES..]);
        let psig = ml_dsa_44::portable::sign(&portable_kp.signing_key, &msg, PQ_CONTEXT, [0; 32]).unwrap();
        assert_eq!(psig.as_ref(), &sig[ED_SIG_BYTES..]);
    }

    fn derive_pq_seed(seed: &[u8; 32]) -> [u8; 32] {
        let mut m = SEED_PQ_DOMAIN.to_vec();
        m.extend_from_slice(seed);
        sha256(&m)
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const KAT_PUB: &str = "05a348fa3a0216dce528e01fbba01e2cd6f1b585b34571d188814e9cd7283617";
    const KAT_SIG: &str = "53a463e046f962b837ae753fe004ca15b3bdf57da02d92826b5ee7b70a056ffd";
}
