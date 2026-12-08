//! Hybrid signature keys: ML-DSA-87 (FIPS 204) AND SLH-DSA-SHA2-256s (FIPS 205).
//!
//! Every spend is signed twice over the same hash and **both** signatures must verify. Both
//! halves resist quantum computers, and they rest on unrelated mathematics: ML-DSA on module
//! lattices, SLH-DSA on nothing but the hash function SHA-2. A break of one family (a new
//! lattice attack, say) is not enough to steal coins; the other half still has to be forged.
//! Both are at NIST's highest security category (5, about 256 bits). The output lock commits
//! to both public keys, so neither half can be swapped out after the fact.
//!
//! Cost, measured in the tests: a public key is 2 656 bytes and a signature 34 419, so one
//! input is about 37 KB. SLH-DSA signs slowly (around a second on a desktop processor) and
//! verifies in milliseconds; the verifier checks the cheap ML-DSA half first.

use crate::hash::{Hash256, sha256};
use fips205::slh_dsa_sha2_256s as slh;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87KeyPair, MLDSA87Signature, MLDSA87VerificationKey};
use zeroize::{Zeroize, Zeroizing};

/// ML-DSA-87 verification key and signature sizes (FIPS 204, Table 2).
pub const MLDSA_PUB_BYTES: usize = 2592;
pub const MLDSA_SIG_BYTES: usize = 4627;
/// SLH-DSA-SHA2-256s public key and signature sizes (FIPS 205, Table 2).
pub const SLH_PUB_BYTES: usize = slh::PK_LEN;
pub const SLH_SIG_BYTES: usize = slh::SIG_LEN;
pub const PUBKEY_BYTES: usize = MLDSA_PUB_BYTES + SLH_PUB_BYTES;
pub const SIG_BYTES: usize = MLDSA_SIG_BYTES + SLH_SIG_BYTES;

const LOCK_DOMAIN: &[u8] = b"nothings/lock/v3";
const SEED_MLDSA_DOMAIN: &[u8] = b"nothings/key-seed/ml-dsa-87/v3";
const SEED_SLH_DOMAINS: [&[u8]; 3] = [b"nothings/key-seed/slh-dsa/sk-seed/v3", b"nothings/key-seed/slh-dsa/sk-prf/v3", b"nothings/key-seed/slh-dsa/pk-seed/v3"];
/// Context string of both schemes: a signature made for another purpose never verifies here.
const CONTEXT: &[u8] = b"nothings/tx/v3";

/// The lock an output carries for the owner of `pubkey` (ML-DSA key followed by the SLH-DSA key).
pub fn lock_for_pubkey(pubkey: &[u8]) -> Hash256 {
    let mut m = Vec::with_capacity(LOCK_DOMAIN.len() + pubkey.len());
    m.extend_from_slice(LOCK_DOMAIN);
    m.extend_from_slice(pubkey);
    sha256(&m)
}

/// Check both signatures of `sig` (ML-DSA then SLH-DSA) over `msg` against `pubkey`.
/// Lengths must be exact; anything else is false before any cryptography runs.
pub fn verify(pubkey: &[u8], sig: &[u8], msg: &Hash256) -> bool {
    if pubkey.len() != PUBKEY_BYTES || sig.len() != SIG_BYTES {
        return false;
    }
    let (ml_pk, slh_pk) = pubkey.split_at(MLDSA_PUB_BYTES);
    let (ml_sig, slh_sig) = sig.split_at(MLDSA_SIG_BYTES);
    let (Ok(ml_pk), Ok(ml_sig)) = (<[u8; MLDSA_PUB_BYTES]>::try_from(ml_pk), <[u8; MLDSA_SIG_BYTES]>::try_from(ml_sig)) else { return false };
    if ml_dsa_87::verify(&MLDSA87VerificationKey::new(ml_pk), msg, CONTEXT, &MLDSA87Signature::new(ml_sig)).is_err() {
        return false;
    }
    let (Ok(slh_pk), Ok(slh_sig)) = (<[u8; SLH_PUB_BYTES]>::try_from(slh_pk), <&[u8; SLH_SIG_BYTES]>::try_from(slh_sig)) else { return false };
    let Ok(slh_pk) = slh::PublicKey::try_from_bytes(slh_pk) else { return false };
    slh_pk.verify(msg, slh_sig, CONTEXT)
}

/// A private key pair. Its secret parts are wiped from memory when it is dropped (the
/// SLH-DSA key by its own library, the ML-DSA key here), and so is every seed on the way.
pub struct Keypair {
    ml: MLDSA87KeyPair,
    slh: slh::PrivateKey,
    slh_pub: [u8; SLH_PUB_BYTES],
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.ml.signing_key.as_mut_slice().zeroize();
    }
}

fn derive(domain: &[u8], seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut m = Zeroizing::new(domain.to_vec());
    m.extend_from_slice(seed);
    Zeroizing::new(sha256(&m))
}

impl Keypair {
    /// Both keys from one 32-byte secret, each part through its own domain-separated hash.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let [sk_seed, sk_prf, pk_seed] = SEED_SLH_DOMAINS.map(|d| derive(d, seed));
        let (slh_pub, slh) = slh::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        Self { ml: ml_dsa_87::generate_key_pair(*derive(SEED_MLDSA_DOMAIN, seed)), slh, slh_pub: slh_pub.into_bytes() }
    }

    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).expect("operating system randomness");
        Self::from_seed(&seed)
    }

    /// ML-DSA key then SLH-DSA key (`PUBKEY_BYTES` in all).
    pub fn public(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(PUBKEY_BYTES);
        o.extend_from_slice(self.ml.verification_key.as_ref());
        o.extend_from_slice(&self.slh_pub);
        o
    }

    pub fn lock(&self) -> Hash256 {
        lock_for_pubkey(&self.public())
    }

    /// Both signatures over `msg` (`SIG_BYTES`). Both schemes sign deterministically (the
    /// variants FIPS 204 and 205 allow), so signing the same data twice gives the same bytes
    /// and a transaction's id does not change under re-signing.
    ///
    /// The signature is checked before it leaves: a computing fault (a flipped bit in memory,
    /// say) can make a signature that gives away part of the key, and such a signature must
    /// never be published. A check that fails stops the program rather than return it.
    pub fn sign(&self, msg: &Hash256) -> Vec<u8> {
        let mut o = Vec::with_capacity(SIG_BYTES);
        let ml = ml_dsa_87::sign(&self.ml.signing_key, msg, CONTEXT, [0u8; 32]).expect("context is short enough");
        o.extend_from_slice(ml.as_ref());
        o.extend_from_slice(&self.slh.try_sign(msg, CONTEXT, false).expect("context is short enough"));
        assert!(verify(&self.public(), &o, msg), "a signature just made does not verify: a hardware fault? Nothing was signed");
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_libraries() {
        let kp = Keypair::from_seed(&[1; 32]);
        assert_eq!(kp.ml.verification_key.as_ref().len(), MLDSA_PUB_BYTES);
        assert_eq!(kp.public().len(), PUBKEY_BYTES);
        assert_eq!(kp.sign(&[0; 32]).len(), SIG_BYTES);
        assert_eq!((PUBKEY_BYTES, SIG_BYTES), (2656, 34419));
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
        // ML-DSA half from the right key, SLH-DSA half from another key: rejected.
        let mut franken = sa[..MLDSA_SIG_BYTES].to_vec();
        franken.extend_from_slice(&sb[MLDSA_SIG_BYTES..]);
        assert!(!verify(&a.public(), &franken, &msg));
        // And the other way round.
        let mut franken = sb[..MLDSA_SIG_BYTES].to_vec();
        franken.extend_from_slice(&sa[MLDSA_SIG_BYTES..]);
        assert!(!verify(&a.public(), &franken, &msg));
        // A signature checked against a public key whose halves come from two owners.
        let mut mixed = a.public()[..MLDSA_PUB_BYTES].to_vec();
        mixed.extend_from_slice(&b.public()[MLDSA_PUB_BYTES..]);
        assert!(!verify(&mixed, &sa, &msg));
        assert_ne!(lock_for_pubkey(&mixed), a.lock(), "the lock commits to both halves");
        assert_ne!(lock_for_pubkey(&mixed), b.lock());
    }

    #[test]
    fn every_flipped_signature_byte_is_rejected() {
        let kp = Keypair::from_seed(&[5; 32]);
        let msg = sha256(b"malleability");
        let sig = kp.sign(&msg);
        // A spread through the ML-DSA body, every byte of its last 100 (hint section), and a
        // spread through the SLH-DSA signature including its first and last bytes.
        let mut idx: Vec<usize> = (0..MLDSA_SIG_BYTES - 100).step_by(37).collect();
        idx.extend(MLDSA_SIG_BYTES - 100..MLDSA_SIG_BYTES + 16);
        idx.extend((MLDSA_SIG_BYTES + 16..SIG_BYTES).step_by(997));
        idx.push(SIG_BYTES - 1);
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
        let vk = MLDSA87VerificationKey::new(kp.public()[..MLDSA_PUB_BYTES].try_into().unwrap());
        let s = MLDSA87Signature::new(sig[..MLDSA_SIG_BYTES].try_into().unwrap());
        assert!(ml_dsa_87::portable::verify(&vk, &msg, CONTEXT, &s).is_ok());
        #[cfg(target_arch = "aarch64")]
        assert!(ml_dsa_87::neon::verify(&vk, &msg, CONTEXT, &s).is_ok());
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            eprintln!("AVX2 backend exercised");
            assert!(ml_dsa_87::avx2::verify(&vk, &msg, CONTEXT, &s).is_ok());
        }
        // The portable backend must agree on keys and signatures byte for byte.
        let portable_kp = ml_dsa_87::portable::generate_key_pair(*derive(SEED_MLDSA_DOMAIN, &[9; 32]));
        assert_eq!(portable_kp.verification_key.as_ref(), &kp.public()[..MLDSA_PUB_BYTES]);
        let psig = ml_dsa_87::portable::sign(&portable_kp.signing_key, &msg, CONTEXT, [0; 32]).unwrap();
        assert_eq!(psig.as_ref(), &sig[..MLDSA_SIG_BYTES]);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const KAT_PUB: &str = "5179e2c280bb9f18c3b607a5bec65d28c29a40dbdc2d8015ed656ef30d4acd60";
    const KAT_SIG: &str = "a096f722e9308f9723f68b1c99d316687dd787735c50a6b3faf240cfbbbb35f6";
}
