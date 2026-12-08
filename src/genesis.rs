//! Genesis nonblock. Its coinbase output is unspendable by consensus rule: the
//! chain never adds it to the UTXO set.

use crate::nonblock::{Nonblock, NonblockHeader};
use crate::params::Params;
use crate::tx::{Transaction, TxOut};

pub const MAINNET_MESSAGE: &[u8] = b"Just nothings";

/// Build the genesis nonblock for `params`; the caller supplies `time` and `nonce`
/// (use the `mine-genesis` binary to find a nonce).
pub fn build(params: &Params, time: u64, message: &[u8], nonce: u32) -> Nonblock {
    let mut cb = Transaction::new_coinbase(0, vec![TxOut { value: params.subsidy(0), lock: [0; 32] }]);
    cb.memo = message.to_vec();
    let mut b = Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: [0; 32], merkle_root: [0; 32], time, bits: params.genesis_bits, nonce }, txs: vec![cb] };
    b.header.merkle_root = b.compute_merkle_root().expect("one tx");
    b
}

/// The regtest genesis (mined on the spot: regtest difficulty is trivial). Its time changes
/// whenever the transaction format does, so a data folder from an older format is refused
/// (`WrongGenesis`) instead of failing to decode.
pub fn regtest(params: &Params) -> Nonblock {
    let mut g = build(params, REGTEST_TIME, b"regtest", 0);
    assert!(g.mine(), "regtest difficulty is trivial");
    g
}

/// 3: ML-DSA-87 + SLH-DSA transactions (was 1_700_000_000 with Ed25519 + ML-DSA-44).
pub const REGTEST_TIME: u64 = 1_700_000_003;

/// The public test network's genesis (mined once with `mine-genesis --testnet`).
pub fn testnet() -> Nonblock {
    build(&Params::testnet(), TESTNET_TIME, TESTNET_MESSAGE, TESTNET_NONCE)
}

pub const TESTNET_MESSAGE: &[u8] = b"Nothings testnet: two quantum-safe signatures on every payment";
pub const TESTNET_TIME: u64 = 1_796_743_881;
pub const TESTNET_NONCE: u32 = 1_327_011_460;
/// Nonblock hash in the conventional reversed (big-endian) display order.
pub const TESTNET_HASH_HEX: &str = "0000000004cd82395ce45e5b5276395691fee4cf28fcf95f00743f2221e7ad65";

/// Frozen mainnet genesis (see `GENESIS` constants below, filled by mining).
pub fn mainnet() -> Nonblock {
    build(&Params::mainnet(), MAINNET_TIME, MAINNET_MESSAGE, MAINNET_NONCE)
}

pub const MAINNET_TIME: u64 = 1_796_723_274;
pub const MAINNET_NONCE: u32 = 1_623_624_844;
/// Nonblock hash in the conventional reversed (big-endian) display order.
pub const MAINNET_HASH_HEX: &str = "00000000001a696fdb1932a016d6a91569e21fca38a7d570027883015ee4795d";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Chain;

    fn display_hash(b: &Nonblock) -> String {
        b.header.hash().iter().rev().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn mainnet_genesis_is_frozen_and_valid() {
        let g = mainnet();
        assert_eq!(display_hash(&g), MAINNET_HASH_HEX);
        assert!(g.header.pow_valid());
        let chain = Chain::new(Params::mainnet(), &g, MAINNET_TIME + 1).unwrap();
        assert_eq!(chain.height(), 0);
        assert_eq!(chain.utxo_count(), 0); // genesis output is unspendable
    }

    #[test]
    fn testnet_genesis_is_frozen_and_valid() {
        let g = testnet();
        assert_eq!(display_hash(&g), TESTNET_HASH_HEX);
        assert!(g.header.pow_valid());
        assert_eq!(Chain::new(Params::testnet(), &g, TESTNET_TIME + 1).unwrap().height(), 0);
    }
}
