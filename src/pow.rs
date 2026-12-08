//! Compact targets and difficulty retargeting (integer arithmetic only).

use crate::hash::Hash256;
use crate::params::Params;
use num_bigint::BigUint;

/// Decode compact `bits`. Rejects negative, zero and overflowing targets.
pub fn bits_to_target(bits: u32) -> Option<BigUint> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 || mantissa == 0 {
        return None;
    }
    let target = if exponent <= 3 { BigUint::from(mantissa >> (8 * (3 - exponent))) } else { BigUint::from(mantissa) << (8 * (exponent - 3)) };
    if target.bits() > 256 || target == BigUint::ZERO {
        return None;
    }
    Some(target)
}

pub fn target_to_bits(target: &BigUint) -> u32 {
    let mut size = target.bits().div_ceil(8) as u32;
    let mut mantissa: u32 = if size <= 3 {
        (target.iter_u32_digits().next().unwrap_or(0)) << (8 * (3 - size))
    } else {
        let shifted: BigUint = target >> (8 * (size - 3));
        shifted.iter_u32_digits().next().unwrap_or(0)
    };
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size += 1;
    }
    (size << 24) | mantissa
}

/// As in Bitcoin, the 32 hash bytes are a little-endian 256-bit number.
pub fn hash_meets_target(hash: &Hash256, target: &BigUint) -> bool {
    BigUint::from_bytes_le(hash) <= *target
}

/// Expected hashes to find a nonblock at `bits`: `2^256 / (target + 1)`.
/// Chains are compared by the sum of this over all their nonblocks.
pub fn nonblock_work(bits: u32) -> BigUint {
    match bits_to_target(bits) {
        Some(t) => (BigUint::from(1u8) << 256) / (t + 1u8),
        None => BigUint::ZERO,
    }
}

/// Cumulative chain work as a fixed 256-bit number (32 bytes, `Copy`, no heap).
/// Limbs are most-significant first so the derived order is numeric order.
/// Addition saturates; overflowing 2^256 would take about 2^186 nonblocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Work([u64; 4]);

impl Work {
    pub const ZERO: Work = Work([0; 4]);
    pub const MAX: Work = Work([u64::MAX; 4]);

    pub fn of_bits(bits: u32) -> Work {
        Work::from_biguint(&nonblock_work(bits))
    }

    pub fn from_biguint(b: &BigUint) -> Work {
        let bytes = b.to_bytes_be();
        if bytes.len() > 32 {
            return Work::MAX;
        }
        let mut buf = [0u8; 32];
        buf[32 - bytes.len()..].copy_from_slice(&bytes);
        let mut limbs = [0u64; 4];
        for (i, l) in limbs.iter_mut().enumerate() {
            *l = u64::from_be_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Work(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, l) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&l.to_be_bytes());
        }
        out
    }

    pub fn from_be_bytes(b: [u8; 32]) -> Work {
        let mut limbs = [0u64; 4];
        for (i, l) in limbs.iter_mut().enumerate() {
            *l = u64::from_be_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Work(limbs)
    }

    pub fn to_biguint(self) -> BigUint {
        let mut buf = Vec::with_capacity(32);
        for l in self.0 {
            buf.extend_from_slice(&l.to_be_bytes());
        }
        BigUint::from_bytes_be(&buf)
    }

    pub fn saturating_add(self, other: Work) -> Work {
        let mut out = [0u64; 4];
        let mut carry = false;
        for i in (0..4).rev() {
            let (a, c1) = self.0[i].overflowing_add(other.0[i]);
            let (b, c2) = a.overflowing_add(u64::from(carry));
            out[i] = b;
            carry = c1 || c2;
        }
        if carry { Work::MAX } else { Work(out) }
    }
}

impl std::fmt::Display for Work {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_biguint())
    }
}

/// `bits` for the nonblock at `height` (a multiple of the retarget interval).
/// `first_time` is the timestamp of nonblock `height - interval`, `last_time`
/// that of nonblock `height - 1`: exactly `interval - 1` nonblock gaps, so the
/// expected span is `(interval - 1) * spacing` (no off-by-one).
pub fn retarget(params: &Params, prev_bits: u32, first_time: u64, last_time: u64) -> Option<u32> {
    let expected = (params.retarget_interval - 1) * params.target_spacing_secs;
    let actual = last_time.saturating_sub(first_time).clamp(expected / 4, expected * 4);
    let limit = bits_to_target(params.pow_limit_bits)?;
    let new = bits_to_target(prev_bits)? * actual / expected;
    let new = if new > limit { limit } else { new };
    // A target that would round down to zero is held at 1 (the hardest there is):
    // refusing it would leave no valid next nonblock and stall the chain for good.
    let new = new.max(BigUint::from(1u8));
    Some(target_to_bits(&new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_never_reaches_a_zero_target() {
        // The hardest target that encodes, made four times harder still.
        let hardest = target_to_bits(&BigUint::from(1u8));
        let p = crate::params::Params::mainnet();
        // The period took a quarter of the expected time (or less): four times harder.
        let next = retarget(&p, hardest, 0, 1).expect("a target");
        assert_eq!(bits_to_target(next).unwrap(), BigUint::from(1u8));
    }

    #[test]
    fn compact_roundtrip() {
        for bits in [0x1d00ffff, 0x207fffff, 0x1b0404cb, 0x03123456] {
            let t = bits_to_target(bits).unwrap();
            assert_eq!(target_to_bits(&t), bits);
        }
    }

    #[test]
    fn work_grows_as_target_shrinks() {
        assert!(nonblock_work(0x1d00ffff) > nonblock_work(0x207fffff));
        assert_eq!(nonblock_work(0x207fffff), BigUint::from(2u8)); // ~half of all hashes pass
    }

    #[test]
    fn work_type_orders_adds_and_saturates() {
        let a = Work::of_bits(0x207fffff);
        let b = Work::of_bits(0x1d00ffff);
        assert!(b > a && a > Work::ZERO);
        assert_eq!(a.saturating_add(a).to_biguint(), a.to_biguint() * 2u8);
        assert_eq!(Work::MAX.saturating_add(a), Work::MAX);
        // carry across limbs
        let big = Work::from_biguint(&BigUint::from(u64::MAX));
        assert_eq!(big.saturating_add(big).to_biguint(), BigUint::from(u64::MAX) * 2u8);
        assert_eq!(Work::from_biguint(&b.to_biguint()), b);
        assert_eq!(a.to_string(), "2");
        assert_eq!(std::mem::size_of::<Work>(), 32);
    }

    #[test]
    fn rejects_bad_bits() {
        assert!(bits_to_target(0x1d80ffff).is_none()); // negative
        assert!(bits_to_target(0x1d000000).is_none()); // zero mantissa
        assert!(bits_to_target(0x2200ffff).is_none()); // overflow
    }

    #[test]
    fn retarget_clamps_and_respects_limit() {
        let p = Params::regtest();
        let exp = (p.retarget_interval - 1) * p.target_spacing_secs;
        // Nonblocks 100x too slow: clamped to 4x easier, then capped at the limit.
        assert_eq!(retarget(&p, p.pow_limit_bits, 0, exp * 100), Some(p.pow_limit_bits));
        // Nonblocks 100x too fast: clamped to 4x harder.
        let harder = retarget(&p, p.pow_limit_bits, 0, 1).unwrap();
        let old = bits_to_target(p.pow_limit_bits).unwrap();
        let new = bits_to_target(harder).unwrap();
        assert!(new <= &old / 4u32 && new * 5u32 > old); // ~4x harder, compact rounding only truncates
    }
}
