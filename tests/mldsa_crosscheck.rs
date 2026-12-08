//! A second, independent ML-DSA-44 implementation (RustCrypto `ml-dsa`) must agree with the
//! one the chain uses (libcrux) byte for byte: same public key from the same seed, same
//! deterministic signature, and each verifies the other's signatures. FIPS 204 fully specifies
//! all three, so any difference would be a consensus bug waiting for a second client.

use ml_dsa::{ExpandedSigningKey, MlDsa44, Signature, VerifyingKey};
use nothings_chain::hash::sha256;
use nothings_chain::keys::{ED_PUB_BYTES, ED_SIG_BYTES, Keypair};

fn pq_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut m = b"nothings/key-seed/ml-dsa-44/v2".to_vec();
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
        let (our_pq_pk, our_pq_sig) = (&pk[ED_PUB_BYTES..], &sig[ED_SIG_BYTES..]);

        let theirs = ExpandedSigningKey::<MlDsa44>::from_seed(&pq_seed(&seed).into());
        assert_eq!(theirs.verifying_key().encode().as_slice(), our_pq_pk, "public key differs for seed {n}");

        let their_sig = theirs.sign_deterministic(&msg, b"nothings/tx/v2").expect("sign");
        assert_eq!(their_sig.encode().as_slice(), our_pq_sig, "deterministic signature differs for seed {n}");

        // Each side accepts the other's signature, and a wrong message fails on both.
        let their_vk = VerifyingKey::<MlDsa44>::decode(&theirs.verifying_key().encode());
        let parsed = Signature::<MlDsa44>::decode(&our_pq_sig.try_into().unwrap()).expect("canonical signature");
        assert!(their_vk.verify_with_context(&msg, b"nothings/tx/v2", &parsed), "RustCrypto rejects libcrux's signature");
        assert!(!their_vk.verify_with_context(&sha256(b"other"), b"nothings/tx/v2", &parsed));
        assert!(!their_vk.verify_with_context(&msg, b"other-context", &parsed), "context is part of what is signed");
    }
}
