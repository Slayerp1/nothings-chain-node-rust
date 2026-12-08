//! Post-quantum key exchange for the Noise handshake.
//!
//! The handshake pattern is Noise `XXhfs` (hybrid forward secrecy): on top of the
//! X25519 exchanges, the initiator sends an ML-KEM public key, the responder
//! encapsulates a secret to it, and that secret is mixed into the handshake's
//! chaining key. The session keys therefore depend on BOTH X25519 and ML-KEM:
//! recorded traffic stays confidential unless an attacker can break both.
//!
//! The KEM is ML-KEM-1024 (FIPS 203, the final standard) from `libcrux-ml-kem`, a
//! formally verified implementation. The `snow` library only names the old
//! pre-standard "Kyber1024" slot, so we plug ML-KEM-1024 into that slot through a
//! custom resolver; both ends are this code, so the pattern name is only a label.
//! (`snow`'s own Kyber backend is the abandoned pre-standard C code.)

use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};
use snow::error::Error;
use snow::params::KemChoice;
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::{BoxedCryptoResolver, CryptoResolver, DefaultResolver, FallbackResolver};
use snow::types::{Dh, Hash, Kem, Random};
use zeroize::Zeroize;

/// ML-KEM-1024 sizes (FIPS 203).
pub const PUBLIC_KEY_LEN: usize = 1568;
pub const CIPHERTEXT_LEN: usize = 1568;
pub const SHARED_SECRET_LEN: usize = 32;
const KEYGEN_SEED_LEN: usize = 64;
const SECRET_KEY_LEN: usize = 3168;

pub struct MlKem1024Kem {
    pk: Vec<u8>,
    sk: Vec<u8>,
}

impl MlKem1024Kem {
    pub fn new() -> Self {
        Self { pk: Vec::new(), sk: Vec::new() }
    }
}

impl Default for MlKem1024Kem {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MlKem1024Kem {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl Kem for MlKem1024Kem {
    /// The Noise name of the slot this occupies (see the module docs).
    fn name(&self) -> &'static str {
        "Kyber1024"
    }

    fn pub_len(&self) -> usize {
        PUBLIC_KEY_LEN
    }

    fn ciphertext_len(&self) -> usize {
        CIPHERTEXT_LEN
    }

    fn shared_secret_len(&self) -> usize {
        SHARED_SECRET_LEN
    }

    fn generate(&mut self, rng: &mut dyn Random) {
        let mut seed = [0u8; KEYGEN_SEED_LEN];
        rng.try_fill_bytes(&mut seed).expect("random source for ML-KEM key generation");
        let kp = mlkem1024::generate_key_pair(seed);
        seed.zeroize();
        self.pk = kp.pk().to_vec();
        self.sk = kp.sk().to_vec();
    }

    fn pubkey(&self) -> &[u8] {
        &self.pk
    }

    fn encapsulate(&self, pubkey: &[u8], shared_secret_out: &mut [u8], ciphertext_out: &mut [u8]) -> Result<(usize, usize), Error> {
        let pk_bytes: [u8; PUBLIC_KEY_LEN] = pubkey.try_into().map_err(|_| Error::Kem)?;
        let pk = MlKem1024PublicKey::from(pk_bytes);
        // FIPS 203 requires checking the encapsulation key before use.
        if !mlkem1024::validate_public_key(&pk) || shared_secret_out.len() < SHARED_SECRET_LEN || ciphertext_out.len() < CIPHERTEXT_LEN {
            return Err(Error::Kem);
        }
        let mut randomness = [0u8; 32];
        getrandom::fill(&mut randomness).map_err(|_| Error::Kem)?;
        let (ct, ss) = mlkem1024::encapsulate(&pk, randomness);
        randomness.zeroize();
        shared_secret_out[..SHARED_SECRET_LEN].copy_from_slice(&ss);
        ciphertext_out[..CIPHERTEXT_LEN].copy_from_slice(ct.as_slice());
        Ok((SHARED_SECRET_LEN, CIPHERTEXT_LEN))
    }

    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<usize, Error> {
        if self.sk.len() != SECRET_KEY_LEN || shared_secret_out.len() < SHARED_SECRET_LEN {
            return Err(Error::Kem);
        }
        let ct_bytes: [u8; CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| Error::Kem)?;
        let ct = MlKem1024Ciphertext::from(ct_bytes);
        let sk_bytes: [u8; SECRET_KEY_LEN] = self.sk.as_slice().try_into().map_err(|_| Error::Kem)?;
        let sk = libcrux_ml_kem::mlkem1024::MlKem1024PrivateKey::from(sk_bytes);
        // ML-KEM decapsulation never fails on a well-sized ciphertext: a tampered one
        // yields an unrelated secret (implicit rejection), which then fails the
        // handshake's authentication a moment later.
        let ss = mlkem1024::decapsulate(&sk, &ct);
        shared_secret_out[..SHARED_SECRET_LEN].copy_from_slice(&ss);
        Ok(SHARED_SECRET_LEN)
    }
}

/// Supplies only the KEM; everything else comes from snow's default resolver.
struct KemOnly;

impl CryptoResolver for KemOnly {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        None
    }
    fn resolve_dh(&self, _: &DHChoice) -> Option<Box<dyn Dh>> {
        None
    }
    fn resolve_hash(&self, _: &HashChoice) -> Option<Box<dyn Hash>> {
        None
    }
    fn resolve_cipher(&self, _: &CipherChoice) -> Option<Box<dyn snow::types::Cipher>> {
        None
    }
    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        match choice {
            KemChoice::Kyber1024 => Some(Box::new(MlKem1024Kem::new())),
        }
    }
}

/// The resolver used for every handshake of this node.
pub fn resolver() -> BoxedCryptoResolver {
    Box::new(FallbackResolver::new(Box::new(KemOnly), Box::new(DefaultResolver)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Os;
    impl Random for Os {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            getrandom::fill(dest).map_err(|_| Error::Rng)
        }
    }

    fn keypair() -> MlKem1024Kem {
        let mut k = MlKem1024Kem::new();
        k.generate(&mut Os);
        k
    }

    #[test]
    fn both_sides_derive_the_same_secret() {
        let receiver = keypair();
        let (mut ss_sender, mut ct) = ([0u8; 32], [0u8; CIPHERTEXT_LEN]);
        let sender = MlKem1024Kem::new();
        let (a, b) = sender.encapsulate(receiver.pubkey(), &mut ss_sender, &mut ct).unwrap();
        assert_eq!((a, b), (32, CIPHERTEXT_LEN));
        let mut ss_receiver = [0u8; 32];
        receiver.decapsulate(&ct, &mut ss_receiver).unwrap();
        assert_eq!(ss_sender, ss_receiver);
        assert_ne!(ss_sender, [0u8; 32]);
    }

    #[test]
    fn a_tampered_ciphertext_gives_an_unrelated_secret_not_the_real_one() {
        let receiver = keypair();
        let (mut ss, mut ct) = ([0u8; 32], [0u8; CIPHERTEXT_LEN]);
        MlKem1024Kem::new().encapsulate(receiver.pubkey(), &mut ss, &mut ct).unwrap();
        ct[100] ^= 1;
        let mut got = [0u8; 32];
        receiver.decapsulate(&ct, &mut got).unwrap();
        assert_ne!(got, ss, "implicit rejection: the tampered ciphertext does not yield the real secret");
    }

    #[test]
    fn every_encapsulation_is_fresh_and_bad_inputs_are_refused() {
        let receiver = keypair();
        let k = MlKem1024Kem::new();
        let (mut s1, mut c1, mut s2, mut c2) = ([0u8; 32], [0u8; CIPHERTEXT_LEN], [0u8; 32], [0u8; CIPHERTEXT_LEN]);
        k.encapsulate(receiver.pubkey(), &mut s1, &mut c1).unwrap();
        k.encapsulate(receiver.pubkey(), &mut s2, &mut c2).unwrap();
        assert_ne!(s1, s2);
        assert_ne!(c1[..], c2[..]);
        assert!(k.encapsulate(&[0u8; 10], &mut s1, &mut c1).is_err(), "wrong key length");
        assert!(MlKem1024Kem::new().decapsulate(&c1, &mut s1).is_err(), "no private key yet");
        assert!(receiver.decapsulate(&c1[..100], &mut s1).is_err(), "wrong ciphertext length");
        // A key with coefficients out of range fails the FIPS 203 check.
        assert!(k.encapsulate(&[0xff; PUBLIC_KEY_LEN], &mut s1, &mut c1).is_err());
    }

    #[test]
    fn the_sizes_are_those_of_ml_kem_1024() {
        let k = keypair();
        assert_eq!((k.pubkey().len(), k.pub_len(), k.ciphertext_len(), k.shared_secret_len()), (1568, 1568, 1568, 32));
    }
}
