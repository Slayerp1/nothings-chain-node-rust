//! Addresses: Base58Check with a 4-byte network version, chosen so every
//! address starts with a fixed prefix (`Noth...` on mainnet, `Nreg...` on
//! regtest). Payload = version(4) || lock(32) || checksum(4), where
//! checksum = first 4 bytes of SHA-256d(version || lock).
//! The Base58 alphabet omits the look-alikes `0 O I l`. Length is always 54.

use crate::hash::{Hash256, sha256d};
use crate::params::Params;
use num_bigint::BigUint;
use thiserror::Error;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const PAYLOAD_LEN: usize = 4 + 32 + 4;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddressError {
    #[error("not a valid address (bad characters, length or checksum)")]
    Invalid,
    #[error("address belongs to another network")]
    WrongNetwork,
}

fn base58_encode(bytes: &[u8]) -> String {
    let mut n = BigUint::from_bytes_be(bytes);
    let base = BigUint::from(58u32);
    let mut out = Vec::new();
    while n != BigUint::ZERO {
        let (q, r) = (&n / &base, &n % &base);
        out.push(ALPHABET[r.iter_u32_digits().next().unwrap_or(0) as usize]);
        n = q;
    }
    out.reverse();
    String::from_utf8(out).expect("alphabet is ASCII")
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut n = BigUint::ZERO;
    for c in s.bytes() {
        let d = ALPHABET.iter().position(|a| *a == c)?;
        n = n * 58u32 + d as u32;
    }
    let bytes = n.to_bytes_be();
    if bytes.len() > PAYLOAD_LEN {
        return None;
    }
    let mut padded = vec![0u8; PAYLOAD_LEN - bytes.len()];
    padded.extend(bytes);
    Some(padded)
}

pub fn encode(params: &Params, lock: &Hash256) -> String {
    let mut payload = Vec::with_capacity(PAYLOAD_LEN);
    payload.extend_from_slice(&params.address_version);
    payload.extend_from_slice(lock);
    let sum = sha256d(&payload);
    payload.extend_from_slice(&sum[..4]);
    base58_encode(&payload)
}

/// Longest Base58 text a 40-byte payload can encode to. Anything longer is refused before
/// decoding, which is quadratic in the input length.
const MAX_ADDRESS_CHARS: usize = 55;

pub fn decode(params: &Params, s: &str) -> Result<Hash256, AddressError> {
    if s.len() > MAX_ADDRESS_CHARS {
        return Err(AddressError::Invalid);
    }
    let payload = base58_decode(s).ok_or(AddressError::Invalid)?;
    // Canonical form only: re-encoding must reproduce the input exactly.
    if base58_encode(&payload) != s {
        return Err(AddressError::Invalid);
    }
    let (body, sum) = payload.split_at(36);
    if sha256d(body)[..4] != *sum {
        return Err(AddressError::Invalid);
    }
    if body[..4] != params.address_version {
        return Err(AddressError::WrongNetwork);
    }
    Ok(body[4..].try_into().expect("32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_prefix_and_length_for_any_lock() {
        let p = Params::mainnet();
        for lock in [[0u8; 32], [0xff; 32], [0x5a; 32], [1; 32]] {
            let a = encode(&p, &lock);
            assert!(a.starts_with("Noth"), "{a}");
            assert_eq!(a.len(), 54, "{a}");
            assert_eq!(decode(&p, &a), Ok(lock));
        }
        assert!(encode(&Params::regtest(), &[9; 32]).starts_with("Nreg"));
    }

    #[test]
    fn rejects_typos_other_networks_and_junk() {
        let p = Params::mainnet();
        let a = encode(&p, &[7; 32]);
        for i in 4..a.len() {
            let mut b = a.clone().into_bytes();
            b[i] = if b[i] == b'2' { b'3' } else { b'2' };
            assert_eq!(decode(&p, &String::from_utf8(b).unwrap()), Err(AddressError::Invalid));
        }
        assert_eq!(decode(&p, &encode(&Params::regtest(), &[7; 32])), Err(AddressError::WrongNetwork));
        assert_eq!(decode(&p, ""), Err(AddressError::Invalid));
        assert_eq!(decode(&p, "0OIl"), Err(AddressError::Invalid));
        assert_eq!(decode(&p, &format!("{a}1")), Err(AddressError::Invalid));
    }

    #[test]
    fn every_address_fits_the_length_cap_and_longer_text_is_refused_at_once() {
        for net in [Params::mainnet(), Params::regtest()] {
            for lock in [[0u8; 32], [0xff; 32], [7; 32]] {
                assert!(encode(&net, &lock).len() <= MAX_ADDRESS_CHARS);
            }
        }
        // A megabyte of valid Base58 digits would take seconds of big-number work.
        let long = "z".repeat(1_000_000);
        let t = std::time::Instant::now();
        assert_eq!(decode(&Params::mainnet(), &long), Err(AddressError::Invalid));
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
    }
}
