use crate::codec::{DecodeError, Reader, write_varint};
use crate::hash::{Hash256, sha256d};
use crate::merkle::merkle_root;
use crate::pow::{bits_to_target, hash_meets_target};
use crate::tx::Transaction;

pub const HEADER_SIZE: usize = 4 + 32 + 32 + 8 + 4 + 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonblockHeader {
    pub version: u32,
    pub prev: Hash256,
    pub merkle_root: Hash256,
    pub time: u64,
    pub bits: u32,
    pub nonce: u32,
}

impl NonblockHeader {
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut o = Vec::with_capacity(HEADER_SIZE);
        o.extend_from_slice(&self.version.to_le_bytes());
        o.extend_from_slice(&self.prev);
        o.extend_from_slice(&self.merkle_root);
        o.extend_from_slice(&self.time.to_le_bytes());
        o.extend_from_slice(&self.bits.to_le_bytes());
        o.extend_from_slice(&self.nonce.to_le_bytes());
        o.try_into().unwrap()
    }

    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(Self { version: r.u32()?, prev: r.array()?, merkle_root: r.array()?, time: r.u64()?, bits: r.u32()?, nonce: r.u32()? })
    }

    pub fn hash(&self) -> Hash256 {
        sha256d(&self.encode())
    }

    pub fn pow_valid(&self) -> bool {
        bits_to_target(self.bits).is_some_and(|t| hash_meets_target(&self.hash(), &t))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nonblock {
    pub header: NonblockHeader,
    pub txs: Vec<Transaction>,
}

impl Nonblock {
    pub const VERSION: u32 = 1;

    pub fn encode(&self) -> Vec<u8> {
        let mut o = self.header.encode().to_vec();
        write_varint(&mut o, self.txs.len() as u64);
        for t in &self.txs {
            o.extend_from_slice(&t.encode());
        }
        o
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let header = NonblockHeader::read(&mut r)?;
        let n = r.count(crate::tx::MIN_TX_BYTES)?;
        let mut txs = crate::codec::prealloc(n);
        for _ in 0..n {
            txs.push(Transaction::read(&mut r)?);
        }
        r.finish()?;
        Ok(Self { header, txs })
    }

    pub fn compute_merkle_root(&self) -> Option<Hash256> {
        let ids: Vec<_> = self.txs.iter().map(Transaction::txid).collect();
        merkle_root(&ids)
    }

    /// Search nonces (for tests, genesis and the miner). Returns false if the
    /// 32-bit space is exhausted; callers then change the coinbase and retry.
    pub fn mine(&mut self) -> bool {
        for nonce in 0..=u32::MAX {
            self.header.nonce = nonce;
            if self.header.pow_valid() {
                return true;
            }
        }
        false
    }
}
