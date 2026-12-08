//! A file carried in a payment's memo: a picture, a receipt, a small document.
//!
//! The memo of a plain payment is text. One with a file starts with a NUL byte, which no text
//! memo can hold (`tx::memo_text` refuses control characters), so older programs show it as
//! "not text" and never misread it:
//!
//! ```text
//! "\0NA1" | flags (1 byte) | varint + name | varint + kind | varint + note | data
//! ```
//!
//! `kind` is a media type such as `image/jpeg`. Flag bit 0 says the data is deflated
//! (RFC 1951); the window compresses whatever gets smaller that way and re-encodes pictures
//! before they get here. Everything is public and stays in the chain for good, like any memo.
//!
//! Reading is careful with what it is handed: lengths are checked against what is there, and
//! inflating stops at `MAX_FILE_BYTES` so a small memo cannot unpack into gigabytes.

use crate::codec::{Reader, write_varint};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use std::io::{Read, Write};

const MAGIC: &[u8; 4] = b"\0NA1";
const DEFLATED: u8 = 1;

/// Largest memo nodes relay (`MempoolConfig::max_memo_bytes`); the chain itself takes twice
/// that, but a payment nobody relays never gets mined.
pub const MAX_MEMO_BYTES: usize = 32 * 1024;
/// Largest file after unpacking.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_NAME: usize = 120;
const MAX_KIND: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub name: String,
    /// Media type, such as `image/png`.
    pub kind: String,
    /// A text note sent along with the file.
    pub note: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttachError {
    #[error("the file is {0} bytes after compression; a payment carries at most {MAX_MEMO_BYTES}")]
    TooLarge(usize),
    #[error("the file is empty")]
    Empty,
}

impl Attachment {
    /// The memo bytes: deflated when that makes it smaller.
    pub fn encode(&self) -> Result<Vec<u8>, AttachError> {
        if self.data.is_empty() {
            return Err(AttachError::Empty);
        }
        let name = clean(&self.name, MAX_NAME);
        let kind = clean_kind(&self.kind);
        let packed = {
            let mut e = DeflateEncoder::new(Vec::new(), Compression::best());
            e.write_all(&self.data).expect("in memory");
            e.finish().expect("in memory")
        };
        let (flags, body) = if packed.len() < self.data.len() { (DEFLATED, packed.as_slice()) } else { (0, self.data.as_slice()) };
        let mut out = Vec::with_capacity(body.len() + 64);
        out.extend_from_slice(MAGIC);
        out.push(flags);
        for part in [name.as_bytes(), kind.as_bytes(), self.note.as_bytes()] {
            write_varint(&mut out, part.len() as u64);
            out.extend_from_slice(part);
        }
        out.extend_from_slice(body);
        if out.len() > MAX_MEMO_BYTES {
            return Err(AttachError::TooLarge(out.len()));
        }
        Ok(out)
    }

    /// The file in a memo, if it holds one and it is whole.
    pub fn decode(memo: &[u8]) -> Option<Attachment> {
        let mut r = Reader::new(memo.strip_prefix(MAGIC.as_slice())?);
        let flags = r.u8().ok()?;
        if flags & !DEFLATED != 0 {
            return None;
        }
        let mut field = |max: usize| -> Option<String> {
            let len = usize::try_from(r.varint().ok()?).ok().filter(|l| *l <= max && *l <= r.remaining())?;
            String::from_utf8(r.bytes(len).ok()?).ok()
        };
        let name = field(MAX_NAME * 4)?;
        let kind = field(MAX_KIND * 4)?;
        let note = field(MAX_MEMO_BYTES)?;
        let rest = r.bytes(r.remaining()).ok()?;
        let rest = rest.as_slice();
        let data = if flags & DEFLATED != 0 {
            let mut out = Vec::new();
            DeflateDecoder::new(rest).take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut out).ok()?;
            if out.len() > MAX_FILE_BYTES {
                return None;
            }
            out
        } else {
            rest.to_vec()
        };
        if data.is_empty() {
            return None;
        }
        Some(Attachment { name: clean(&name, MAX_NAME), kind: clean_kind(&kind), note: crate::tx::memo_text(note.as_bytes()).unwrap_or_default(), data })
    }

    pub fn is_image(&self) -> bool {
        matches!(self.kind.as_str(), "image/jpeg" | "image/png")
    }
}

/// Whether a memo carries a file (without unpacking it).
pub fn is_attachment(memo: &[u8]) -> bool {
    memo.starts_with(MAGIC)
}

/// A file name or type to show: no path parts, no control or direction characters, not too long.
fn clean(s: &str, max: usize) -> String {
    let base = s.rsplit(['/', '\\']).next().unwrap_or("");
    let text = crate::tx::memo_text(base.as_bytes()).unwrap_or_default();
    let t: String = text.chars().filter(|c| !c.is_control()).take(max).collect();
    let t = t.trim().trim_start_matches('.').to_string();
    if t.is_empty() { "file".into() } else { t }
}

/// A media type as `type/subtype`, lower case; anything else becomes the generic one.
fn clean_kind(s: &str) -> String {
    let k = s.trim().to_ascii_lowercase();
    let ok = k.len() <= MAX_KIND && k.split_once('/').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty()) && k.chars().all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c));
    if ok { k } else { "application/octet-stream".into() }
}

/// The media type for a file name, by its extension.
pub fn kind_for(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "txt" | "md" | "csv" | "log" => "text/plain",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_goes_into_a_memo_and_back() {
        let text = Attachment { name: "receipt.txt".into(), kind: kind_for("receipt.txt").into(), note: "for March".into(), data: b"rent ".repeat(500) };
        let memo = text.encode().unwrap();
        assert!(is_attachment(&memo) && memo.len() < 200, "repetitive text deflates: {}", memo.len());
        assert_eq!(crate::tx::memo_text(&memo), None, "never shown as text");
        assert_eq!(Attachment::decode(&memo).unwrap(), text);
        // Random bytes do not deflate: stored as they are.
        let mut noise = vec![0u8; 4000];
        getrandom::fill(&mut noise).unwrap();
        let raw = Attachment { name: "x.bin".into(), kind: "application/octet-stream".into(), note: String::new(), data: noise };
        let memo = raw.encode().unwrap();
        assert_eq!(memo[4], 0);
        assert_eq!(Attachment::decode(&memo).unwrap(), raw);
        assert!(Attachment::decode(b"just a note").is_none());
    }

    #[test]
    fn hostile_memos_are_refused() {
        // Too big for nodes to relay.
        let mut big = vec![0u8; MAX_MEMO_BYTES];
        getrandom::fill(&mut big).unwrap();
        assert!(matches!(Attachment { name: "a".into(), kind: "b".into(), note: String::new(), data: big }.encode(), Err(AttachError::TooLarge(_))));
        // A bomb: a few kilobytes that unpack past the limit.
        let bomb = Attachment { name: "z".into(), kind: "text/plain".into(), note: String::new(), data: vec![0u8; MAX_FILE_BYTES + 10] };
        let mut memo = Vec::from(MAGIC.as_slice());
        memo.push(DEFLATED);
        for part in [b"z".as_slice(), b"text/plain", b""] {
            write_varint(&mut memo, part.len() as u64);
            memo.extend_from_slice(part);
        }
        let mut e = DeflateEncoder::new(Vec::new(), Compression::best());
        e.write_all(&bomb.data).unwrap();
        memo.extend_from_slice(&e.finish().unwrap());
        assert!(memo.len() < 4096);
        assert!(Attachment::decode(&memo).is_none());
        // Lengths past the end, unknown flags, truncated.
        assert!(Attachment::decode(b"\0NA1\x00\xff").is_none());
        assert!(Attachment::decode(b"\0NA1\x02\x01a\x01b\x00data").is_none());
        assert!(Attachment::decode(b"\0NA1\x00\x01a\x01b\x00").is_none(), "no data");
        // A name that tries to be a path or to hide its extension.
        let tricky = Attachment { name: "..\\..\\evil\u{202E}gpj.exe".into(), kind: "image/jpeg".into(), note: String::new(), data: vec![1, 2, 3] };
        let back = Attachment::decode(&tricky.encode().unwrap()).unwrap();
        assert_eq!(back.name, "evilgpj.exe");
    }
}
