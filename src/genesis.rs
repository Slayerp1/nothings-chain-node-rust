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

/// Frozen mainnet genesis (see `GENESIS` constants below, filled by mining).
pub fn mainnet() -> Nonblock {
    build(&Params::mainnet(), MAINNET_TIME, MAINNET_MESSAGE, MAINNET_NONCE)
}

pub const MAINNET_TIME: u64 = 1_796_359_482;
pub const MAINNET_NONCE: u32 = 2_055_795_551;
/// Nonblock hash in the conventional reversed (big-endian) display order.
pub const MAINNET_HASH_HEX: &str = "00000000030962d76f5a05fd0346b37616d1e35d8e7773cb0c8db6227f3c962e";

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
}
