//! Nothings Chain consensus core.
//!
//! Integer-only amounts, canonical binary serialization, double post-quantum
//! signatures (ML-DSA-87 and SLH-DSA) bound to a chain id, and strict nonblock validation. No floats and no JSON
//! anywhere in consensus code.

#![forbid(unsafe_code)]

pub mod address;
pub mod armor;
pub mod attachment;
pub mod cache;
pub mod chain;
pub mod codec;
pub mod genesis;
pub mod gpu;
pub mod hash;
pub mod keys;
pub mod mempool;
pub mod merkle;
pub mod miner;
pub mod net;
pub mod network;
pub mod nonblock;
pub mod params;
pub mod policy;
pub mod pow;
pub mod private;
pub mod pst;
pub mod storage;
pub mod tx;
pub mod vault;
pub mod wallet;
