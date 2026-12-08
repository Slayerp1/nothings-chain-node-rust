//! SHA-256d Merkle tree (as in Bitcoin) with domain-separated leaves/nodes and no duplicate-last-node
//! rule (an odd node is promoted unchanged). This removes both the
//! second-preimage and the duplicate-transaction mutation problems.

use crate::hash::{Hash256, sha256d};

fn leaf(txid: &Hash256) -> Hash256 {
    let mut b = [0u8; 33];
    b[1..].copy_from_slice(txid);
    sha256d(&b)
}

fn node(l: &Hash256, r: &Hash256) -> Hash256 {
    let mut b = [0u8; 65];
    b[0] = 1;
    b[1..33].copy_from_slice(l);
    b[33..].copy_from_slice(r);
    sha256d(&b)
}

pub fn merkle_root(txids: &[Hash256]) -> Option<Hash256> {
    if txids.is_empty() {
        return None;
    }
    let mut layer: Vec<Hash256> = txids.iter().map(leaf).collect();
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|c| if c.len() == 2 { node(&c[0], &c[1]) } else { c[0] }).collect();
    }
    Some(layer[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicating_last_tx_changes_root() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
    }

    #[test]
    fn single_and_empty() {
        assert!(merkle_root(&[]).is_none());
        assert!(merkle_root(&[[9u8; 32]]).is_some());
    }
}
