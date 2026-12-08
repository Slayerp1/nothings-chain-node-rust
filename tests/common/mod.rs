//! Shared test keys. Hybrid keys (Ed25519 + ML-DSA-44) cost a few milliseconds to
//! derive, so each seed is derived once per test binary and shared.
#![allow(dead_code)]

use nothings_chain::hash::Hash256;
pub use nothings_chain::keys::Keypair;
use nothings_chain::tx::{Transaction, Unlock};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub fn key(n: u8) -> Arc<Keypair> {
    static CACHE: OnceLock<Mutex<HashMap<u8, Arc<Keypair>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default).lock().unwrap().entry(n).or_insert_with(|| Arc::new(Keypair::from_seed(&[n; 32]))).clone()
}

pub fn lock(k: &Keypair) -> Hash256 {
    k.lock()
}

/// The signature of plain-address input `i`.
pub fn sig_mut(tx: &mut Transaction, i: usize) -> &mut Vec<u8> {
    tx.inputs[i].signature_mut().expect("a plain-address input")
}

/// Replace the public key of plain-address input `i`.
pub fn set_pubkey(tx: &mut Transaction, i: usize, pk: Vec<u8>) {
    if let Unlock::Key { pubkey, .. } = &mut tx.inputs[i].unlock {
        *pubkey = pk;
    }
}
