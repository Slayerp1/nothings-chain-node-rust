//! A password on the wallet file.
//!
//! The recovery phrase is sealed with XChaCha20-Poly1305 under a key that Argon2id stretches
//! from the password, with a fresh random salt and nonce on every save. The file stays one line
//! of text, so it is plain which kind it is:
//!
//! ```text
//! nothings-sealed-1 argon2id m=65536 t=3 p=1 salt=<32 hex> nonce=<48 hex> data=<hex>
//! ```
//!
//! Everything before ` data=` is authenticated along with the phrase, so the cost settings
//! cannot be changed without the file failing to open. A wrong password and a damaged file
//! look the same to the cipher; the parser tells them apart where it can.
//!
//! A wallet file without the header is the old plain phrase and still opens without a
//! password.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::Zeroizing;

const HEADER: &str = "nothings-sealed-1";

/// Memory Argon2id uses for a new file, in KiB (64 MiB): about half a second on a laptop.
pub const MEMORY_KIB: u32 = 64 * 1024;
/// Passes over that memory.
pub const PASSES: u32 = 3;
/// Shortest password the programs accept for a new file.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Limits on the settings a file may ask for, so a damaged or planted file cannot make the
/// program allocate gigabytes or spin for minutes.
const MIN_MEMORY_KIB: u32 = 8 * 1024;
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_PASSES: u32 = 16;
const MAX_LANES: u32 = 4;
/// A phrase of 24 words is under 256 bytes; anything far larger is not a wallet.
const MAX_SECRET_BYTES: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("the password is wrong")]
    WrongPassword,
    #[error("the wallet file is damaged or was made by a newer version")]
    Damaged,
    #[error("the password is empty")]
    EmptyPassword,
}

/// Whether `text` (a wallet file) is sealed with a password.
pub fn is_sealed(text: &str) -> bool {
    text.trim_start().starts_with(HEADER)
}

/// Seal `secret` with `password`, giving the text of the file.
pub fn seal(secret: &str, password: &str) -> Result<String, VaultError> {
    seal_with(secret, password, MEMORY_KIB, PASSES)
}

fn seal_with(secret: &str, password: &str, memory_kib: u32, passes: u32) -> Result<String, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).expect("operating system randomness");
    getrandom::fill(&mut nonce).expect("operating system randomness");
    let head = format!("{HEADER} argon2id m={memory_kib} t={passes} p=1 salt={} nonce={}", hex(&salt), hex(&nonce));
    let key = stretch(password, &salt, memory_kib, passes, 1)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
    let data = cipher.encrypt(&XNonce::from(nonce), Payload { msg: secret.as_bytes(), aad: head.as_bytes() }).map_err(|_| VaultError::Damaged)?;
    Ok(format!("{head} data={}\n", hex(&data)))
}

/// Open a sealed file with `password`: the phrase inside.
pub fn open(text: &str, password: &str) -> Result<Zeroizing<String>, VaultError> {
    let line = text.trim();
    let (head, data) = line.rsplit_once(" data=").ok_or(VaultError::Damaged)?;
    let mut parts = head.split(' ');
    if parts.next() != Some(HEADER) || parts.next() != Some("argon2id") {
        return Err(VaultError::Damaged);
    }
    let mut field = |name: &str| parts.next().and_then(|p| p.strip_prefix(name)).ok_or(VaultError::Damaged);
    let number = |s: &str| s.parse::<u32>().map_err(|_| VaultError::Damaged);
    let memory = number(field("m=")?)?;
    let passes = number(field("t=")?)?;
    let lanes = number(field("p=")?)?;
    let salt = unhex(field("salt=")?).ok_or(VaultError::Damaged)?;
    let nonce: [u8; 24] = unhex(field("nonce=")?).and_then(|n| n.try_into().ok()).ok_or(VaultError::Damaged)?;
    if parts.next().is_some()
        || !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory)
        || !(1..=MAX_PASSES).contains(&passes)
        || !(1..=MAX_LANES).contains(&lanes)
        || !(8..=64).contains(&salt.len())
        || data.len() > 2 * (MAX_SECRET_BYTES + 16)
    {
        return Err(VaultError::Damaged);
    }
    let data = unhex(data).ok_or(VaultError::Damaged)?;
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    let key = stretch(password, &salt, memory, passes, lanes)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
    let plain = Zeroizing::new(cipher.decrypt(&XNonce::from(nonce), Payload { msg: &data, aad: head.as_bytes() }).map_err(|_| VaultError::WrongPassword)?);
    let text = std::str::from_utf8(&plain).map_err(|_| VaultError::Damaged)?;
    Ok(Zeroizing::new(text.to_string()))
}

fn stretch(password: &str, salt: &[u8], memory_kib: u32, passes: u32, lanes: u32) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(memory_kib, passes, lanes, Some(32)).map_err(|_| VaultError::Damaged)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, &mut key[..]).map_err(|_| VaultError::Damaged)?;
    Ok(key)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    // The smallest cost the parser allows, so the tests stay fast.
    fn quick(secret: &str, pw: &str) -> String {
        seal_with(secret, pw, MIN_MEMORY_KIB, 1).unwrap()
    }

    #[test]
    fn a_sealed_phrase_opens_only_with_its_password() {
        let file = quick(WORDS, "correct horse");
        assert!(is_sealed(&file));
        assert!(!is_sealed(WORDS));
        assert!(!file.contains("abandon"));
        assert_eq!(*open(&file, "correct horse").unwrap(), WORDS);
        assert_eq!(open(&file, "correct hors"), Err(VaultError::WrongPassword));
        assert_eq!(open(&file, ""), Err(VaultError::EmptyPassword));
        // Every save gets a new salt and nonce.
        assert_ne!(quick(WORDS, "correct horse"), file);
    }

    #[test]
    fn a_changed_file_does_not_open() {
        let file = quick(WORDS, "pw-pw-pw-pw");
        // Lower cost settings: authenticated, so the file fails rather than opening cheaply.
        let cheaper = file.replace(" t=1 ", " t=2 ");
        assert_eq!(open(&cheaper, "pw-pw-pw-pw"), Err(VaultError::WrongPassword));
        // A flipped bit in the data.
        let (head, data) = file.trim().rsplit_once(" data=").unwrap();
        let flipped = format!("{head} data={}{}", if data.starts_with('0') { '1' } else { '0' }, &data[1..]);
        assert_eq!(open(&flipped, "pw-pw-pw-pw"), Err(VaultError::WrongPassword));
        // Settings outside the limits are refused before any work is done.
        assert_eq!(open(&file.replace(" m=8192 ", " m=99999999 "), "pw-pw-pw-pw"), Err(VaultError::Damaged));
        assert_eq!(open(&file.replace(" p=1 ", " p=99 "), "pw-pw-pw-pw"), Err(VaultError::Damaged));
        assert_eq!(open("nothings-sealed-1 garbage", "pw"), Err(VaultError::Damaged));
        assert_eq!(open(&file.replace("salt=", "salt=zz"), "pw-pw-pw-pw"), Err(VaultError::Damaged));
    }

    #[test]
    fn the_new_file_settings_open_too() {
        let file = seal("x", "a long enough password").unwrap();
        assert!(file.contains(&format!(" m={MEMORY_KIB} t={PASSES} p=1 ")));
        assert_eq!(*open(&file, "a long enough password").unwrap(), "x");
    }
}
