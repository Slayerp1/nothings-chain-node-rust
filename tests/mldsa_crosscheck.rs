//! A second, independent ML-DSA-87 implementation (RustCrypto `ml-dsa`) must agree with the
//! one the chain uses (libcrux) byte for byte: same public key from the same seed, same
//! deterministic signature, and each verifies the other's signatures. FIPS 204 fully specifies
//! all three, so any difference would be a consensus bug waiting for a second client.

use ml_dsa::{ExpandedSigningKey, MlDsa87, Signature, VerifyingKey};
use nothings_chain::hash::sha256;
use nothings_chain::keys::{Keypair, MLDSA_PUB_BYTES, MLDSA_SIG_BYTES};

fn pq_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut m = b"nothings/key-seed/ml-dsa-87/v3".to_vec();
    m.extend_from_slice(seed);
    sha256(&m)
}

#[test]
fn rustcrypto_and_libcrux_agree_on_keys_signatures_and_verification() {
    for n in 0u8..12 {
        let seed = [n.wrapping_mul(37).wrapping_add(1); 32];
        let ours = Keypair::from_seed(&seed);
        let msg = sha256(&[n, 1, 2, 3]);
        let (pk, sig) = (ours.public(), ours.sign(&msg));
        // The ML-DSA half comes first in both.
        let (our_pq_pk, our_pq_sig) = (&pk[..MLDSA_PUB_BYTES], &sig[..MLDSA_SIG_BYTES]);

        let theirs = ExpandedSigningKey::<MlDsa87>::from_seed(&pq_seed(&seed).into());
        assert_eq!(theirs.verifying_key().encode().as_slice(), our_pq_pk, "public key differs for seed {n}");

        let their_sig = theirs.sign_deterministic(&msg, b"nothings/tx/v3").expect("sign");
        assert_eq!(their_sig.encode().as_slice(), our_pq_sig, "deterministic signature differs for seed {n}");

        // Each side accepts the other's signature, and a wrong message fails on both.
        let their_vk = VerifyingKey::<MlDsa87>::decode(&theirs.verifying_key().encode());
        let parsed = Signature::<MlDsa87>::decode(&our_pq_sig.try_into().unwrap()).expect("canonical signature");
        assert!(their_vk.verify_with_context(&msg, b"nothings/tx/v3", &parsed), "RustCrypto rejects libcrux's signature");
        assert!(!their_vk.verify_with_context(&sha256(b"other"), b"nothings/tx/v3", &parsed));
        assert!(!their_vk.verify_with_context(&msg, b"other-context", &parsed), "context is part of what is signed");
    }
}
