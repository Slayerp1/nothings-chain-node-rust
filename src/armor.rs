//! Text form for things people pass to each other by hand: a public key for a multisig
//! partner, a policy, a partially signed transaction. `<prefix>:<base64url>` where the
//! payload ends in the first 4 bytes of its double SHA-256, so a mangled copy is refused
//! instead of being read as something else.

use crate::hash::sha256d;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Longest text accepted (a 15-key policy or a partially signed transaction fits).
pub const MAX_ARMOR_CHARS: usize = 400_000;

pub fn encode(prefix: &str, data: &[u8]) -> String {
    let mut b = data.to_vec();
    b.extend_from_slice(&sha256d(data)[..4]);
    let mut out = String::with_capacity(prefix.len() + 1 + b.len() * 4 / 3 + 4);
    out.push_str(prefix);
    out.push(':');
    for chunk in b.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// The payload, if `text` is `prefix:` followed by intact data. Whitespace (line breaks
/// from mail or chat) is ignored.
pub fn decode(prefix: &str, text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_ARMOR_CHARS {
        return None;
    }
    let body = text.trim().strip_prefix(prefix)?.strip_prefix(':')?;
    let digits: Vec<u8> = body.bytes().filter(|c| !c.is_ascii_whitespace()).map(|c| ALPHABET.iter().position(|a| *a == c).map(|p| p as u8)).collect::<Option<_>>()?;
    if digits.len() % 4 == 1 {
        return None;
    }
    let mut b = Vec::with_capacity(digits.len() * 3 / 4);
    for chunk in digits.chunks(4) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &d)| n | (u32::from(d) << (18 - 6 * i)));
        for i in 0..chunk.len() - 1 {
            b.push((n >> (16 - 8 * i)) as u8);
        }
        // Unused low bits must be zero: one text per payload.
        let used = (chunk.len() - 1) * 8;
        if n & ((1u32 << (24 - used)) - 1) != 0 {
            return None;
        }
    }
    if b.len() < 4 {
        return None;
    }
    let (data, sum) = b.split_at(b.len() - 4);
    (sha256d(data)[..4] == *sum).then(|| data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_length_and_refuses_damage() {
        for len in 0..70 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let t = encode("nothings-test1", &data);
            assert_eq!(decode("nothings-test1", &t).unwrap(), data, "{len}");
            assert_eq!(decode("nothings-test1", &format!("  {}\n", t.replacen(':', ":\n", 1))).unwrap(), data);
            assert!(decode("nothings-other1", &t).is_none());
            if len > 0 {
                let mut bad = t.clone().into_bytes();
                let last = bad.len() - 1;
                bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
                assert!(decode("nothings-test1", &String::from_utf8(bad).unwrap()).is_none());
            }
        }
        assert!(decode("p", "p:!!!").is_none());
        assert!(decode("p", &format!("p:{}", "A".repeat(MAX_ARMOR_CHARS))).is_none());
    }
}
