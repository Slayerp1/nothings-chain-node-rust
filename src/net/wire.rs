//! Wire protocol (Bitcoin-style framing, our own messages).
//!
//! ```text
//! frame = magic(4) | command(12, ASCII, NUL padded) | length u32 LE | checksum(4) | payload
//! checksum = first 4 bytes of sha256d(payload)
//! ```
//!
//! Everything a remote peer controls is bounded before it is allocated: the
//! magic and command are checked as soon as the 24-byte header is in, and the
//! length against a per-command maximum before a single payload byte is read.
//! Decoding is strict (no trailing bytes, canonical varints, item counts that
//! must fit in the payload).

use super::addrman::NetAddr;
use crate::codec::{DecodeError, Reader, write_varint};
use crate::hash::{Hash256, sha256d};
use crate::nonblock::{HEADER_SIZE, Nonblock, NonblockHeader};
use crate::tx::{MAX_TX_BYTES, Transaction};
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use thiserror::Error;

pub const HEADER_LEN: usize = 24;
/// 2: the version message carries the listening port.
pub const PROTOCOL_VERSION: u32 = 3;
pub const MAX_INV_ITEMS: usize = 5_000;
pub const MAX_HEADERS: usize = 2_000;
pub const MAX_LOCATOR: usize = 64;
pub const MAX_ADDRS: usize = 1_000;
const ADDR_WIRE_LEN: usize = 16 + 2 + 8;
pub const MAX_USER_AGENT: usize = 64;
/// A full nonblock plus framing slack.
pub const MAX_NONBLOCK_WIRE: usize = 8_100_000;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("wrong network magic")]
    BadMagic,
    #[error("unknown command")]
    UnknownCommand,
    #[error("payload larger than the limit for this command")]
    TooLarge,
    #[error("checksum mismatch")]
    BadChecksum,
    #[error("malformed payload: {0}")]
    Malformed(&'static str),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed")]
    Closed,
}

impl From<DecodeError> for WireError {
    fn from(_: DecodeError) -> Self {
        WireError::Malformed("decode")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvKind {
    Tx = 1,
    Nonblock = 2,
}

/// An address as 16 bytes (IPv4 mapped into IPv6); all zeros stands for "unknown".
fn ip_bytes(ip: Option<IpAddr>) -> [u8; 16] {
    match ip {
        Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped().octets(),
        Some(IpAddr::V6(v6)) => v6.octets(),
        None => [0; 16],
    }
}

fn ip_from_bytes(b: [u8; 16]) -> Option<IpAddr> {
    if b == [0; 16] {
        return None;
    }
    let ip = Ipv6Addr::from(b);
    Some(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvItem {
    pub kind: InvKind,
    pub hash: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMsg {
    pub protocol: u32,
    pub services: u64,
    pub time: u64,
    /// Random per node start; two connections with the same nonce are one node talking to itself.
    pub nonce: u64,
    pub genesis: Hash256,
    pub height: u64,
    /// The port this node accepts peers on, 0 if it accepts none. The peer it talks to
    /// combines it with the address it sees the connection come from: an address a node
    /// cannot fake for someone else, which spreads by gossip so others can reach it too.
    pub listen_port: u16,
    /// Whether the sender wants transactions and addresses from this connection. A node keeps
    /// a few outbound connections that carry nonblocks only: nobody can map who sent which
    /// transaction through them, and they are a second way in if the others are eclipsed.
    pub relay: bool,
    /// The address the sender sees this connection coming from (the receiver's public address
    /// when the sender is on the internet). A node behind a router learns its outside address
    /// this way, also after it changes, and announces it when enough peers agree.
    pub seen_ip: Option<IpAddr>,
    pub user_agent: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Version(VersionMsg),
    Verack,
    Ping(u64),
    Pong(u64),
    Inv(Vec<InvItem>),
    GetData(Vec<InvItem>),
    NotFound(Vec<InvItem>),
    GetHeaders {
        locator: Vec<Hash256>,
        stop: Hash256,
    },
    Headers(Vec<NonblockHeader>),
    Tx(Transaction),
    Nonblock(Nonblock),
    /// Ask a peer for addresses of other nodes.
    GetAddr,
    /// Addresses of other nodes (at most 1 000).
    Addr(Vec<NetAddr>),
}

impl Message {
    pub fn command(&self) -> &'static str {
        match self {
            Message::Version(_) => "version",
            Message::Verack => "verack",
            Message::Ping(_) => "ping",
            Message::Pong(_) => "pong",
            Message::Inv(_) => "inv",
            Message::GetData(_) => "getdata",
            Message::NotFound(_) => "notfound",
            Message::GetHeaders { .. } => "getheaders",
            Message::Headers(_) => "headers",
            Message::Tx(_) => "tx",
            Message::Nonblock(_) => "nonblock",
            Message::GetAddr => "getaddr",
            Message::Addr(_) => "addr",
        }
    }

    pub fn payload(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match self {
            Message::Version(v) => {
                o.extend_from_slice(&v.protocol.to_le_bytes());
                o.extend_from_slice(&v.services.to_le_bytes());
                o.extend_from_slice(&v.time.to_le_bytes());
                o.extend_from_slice(&v.nonce.to_le_bytes());
                o.extend_from_slice(&v.genesis);
                o.extend_from_slice(&v.height.to_le_bytes());
                o.extend_from_slice(&v.listen_port.to_le_bytes());
                o.push(u8::from(v.relay));
                o.extend_from_slice(&ip_bytes(v.seen_ip));
                write_varint(&mut o, v.user_agent.len() as u64);
                o.extend_from_slice(v.user_agent.as_bytes());
            }
            Message::Verack => {}
            Message::Ping(n) | Message::Pong(n) => o.extend_from_slice(&n.to_le_bytes()),
            Message::Inv(items) | Message::GetData(items) | Message::NotFound(items) => {
                write_varint(&mut o, items.len() as u64);
                for i in items {
                    o.push(i.kind as u8);
                    o.extend_from_slice(&i.hash);
                }
            }
            Message::GetHeaders { locator, stop } => {
                write_varint(&mut o, locator.len() as u64);
                for h in locator {
                    o.extend_from_slice(h);
                }
                o.extend_from_slice(stop);
            }
            Message::Headers(hs) => {
                write_varint(&mut o, hs.len() as u64);
                for h in hs {
                    o.extend_from_slice(&h.encode());
                }
            }
            Message::Tx(t) => o = t.encode(),
            Message::Nonblock(b) => o = b.encode(),
            Message::GetAddr => {}
            Message::Addr(list) => {
                write_varint(&mut o, list.len() as u64);
                for n in list {
                    let ip6 = match n.addr.ip() {
                        IpAddr::V4(v) => v.to_ipv6_mapped(),
                        IpAddr::V6(v) => v,
                    };
                    o.extend_from_slice(&ip6.octets());
                    o.extend_from_slice(&n.addr.port().to_be_bytes());
                    o.extend_from_slice(&n.time.to_le_bytes());
                }
            }
        }
        o
    }

    pub fn decode(command: &str, payload: &[u8]) -> Result<Message, WireError> {
        let mut r = Reader::new(payload);
        let msg = match command {
            "version" => {
                let protocol = r.u32()?;
                let services = r.u64()?;
                let time = r.u64()?;
                let nonce = r.u64()?;
                let genesis = r.array::<32>()?;
                let height = r.u64()?;
                let listen_port = u16::from_le_bytes(r.array::<2>()?);
                let relay = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(WireError::Malformed("relay flag")),
                };
                let seen_ip = ip_from_bytes(r.array::<16>()?);
                let n = r.count(1)?;
                if n > MAX_USER_AGENT {
                    return Err(WireError::Malformed("user agent too long"));
                }
                let mut ua = crate::codec::prealloc(n);
                for _ in 0..n {
                    ua.push(r.u8()?);
                }
                let user_agent = String::from_utf8(ua).map_err(|_| WireError::Malformed("user agent not UTF-8"))?;
                Message::Version(VersionMsg { protocol, services, time, nonce, genesis, height, listen_port, relay, seen_ip, user_agent })
            }
            "verack" => Message::Verack,
            "ping" => Message::Ping(r.u64()?),
            "pong" => Message::Pong(r.u64()?),
            "inv" | "getdata" | "notfound" => {
                let n = r.count(33)?;
                if n > MAX_INV_ITEMS {
                    return Err(WireError::Malformed("too many items"));
                }
                let mut items = crate::codec::prealloc(n);
                for _ in 0..n {
                    let kind = match r.u8()? {
                        1 => InvKind::Tx,
                        2 => InvKind::Nonblock,
                        _ => return Err(WireError::Malformed("unknown inventory kind")),
                    };
                    items.push(InvItem { kind, hash: r.array()? });
                }
                match command {
                    "inv" => Message::Inv(items),
                    "getdata" => Message::GetData(items),
                    _ => Message::NotFound(items),
                }
            }
            "getheaders" => {
                let n = r.count(32)?;
                if n > MAX_LOCATOR {
                    return Err(WireError::Malformed("locator too long"));
                }
                let mut locator = crate::codec::prealloc(n);
                for _ in 0..n {
                    locator.push(r.array()?);
                }
                Message::GetHeaders { locator, stop: r.array()? }
            }
            "headers" => {
                let n = r.count(HEADER_SIZE)?;
                if n > MAX_HEADERS {
                    return Err(WireError::Malformed("too many headers"));
                }
                let mut hs = crate::codec::prealloc(n);
                for _ in 0..n {
                    hs.push(NonblockHeader::read(&mut r)?);
                }
                Message::Headers(hs)
            }
            "getaddr" => Message::GetAddr,
            "addr" => {
                let n = r.count(ADDR_WIRE_LEN)?;
                if n > MAX_ADDRS {
                    return Err(WireError::Malformed("too many addresses"));
                }
                let mut list = crate::codec::prealloc(n);
                for _ in 0..n {
                    let ip = Ipv6Addr::from(r.array::<16>()?);
                    let port = u16::from_be_bytes(r.array::<2>()?);
                    let time = r.u64()?;
                    let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
                    list.push(NetAddr { addr: SocketAddr::new(ip, port), time });
                }
                Message::Addr(list)
            }
            "tx" => return Ok(Message::Tx(Transaction::decode(payload)?)),
            "nonblock" => return Ok(Message::Nonblock(Nonblock::decode(payload)?)),
            _ => return Err(WireError::UnknownCommand),
        };
        r.finish()?;
        Ok(msg)
    }
}

/// Largest payload accepted for a command; `None` for an unknown command.
pub fn payload_limit(command: &str) -> Option<usize> {
    Some(match command {
        "version" => 512,
        "verack" => 0,
        "ping" | "pong" => 8,
        "inv" | "getdata" | "notfound" => 5 + MAX_INV_ITEMS * 33,
        "getheaders" => 5 + MAX_LOCATOR * 32 + 32,
        "headers" => 5 + MAX_HEADERS * HEADER_SIZE,
        "tx" => MAX_TX_BYTES + 64,
        "nonblock" => MAX_NONBLOCK_WIRE,
        "getaddr" => 0,
        "addr" => 5 + MAX_ADDRS * ADDR_WIRE_LEN,
        _ => return None,
    })
}

pub fn encode_frame(magic: [u8; 4], msg: &Message) -> Vec<u8> {
    let payload = msg.payload();
    let mut f = Vec::with_capacity(HEADER_LEN + payload.len());
    f.extend_from_slice(&magic);
    let mut cmd = [0u8; 12];
    let name = msg.command().as_bytes();
    cmd[..name.len()].copy_from_slice(name);
    f.extend_from_slice(&cmd);
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(&sha256d(&payload)[..4]);
    f.extend_from_slice(&payload);
    f
}

/// Parsed, validated frame header.
struct FrameHeader {
    command: String,
    len: usize,
    checksum: [u8; 4],
}

fn parse_header(magic: [u8; 4], h: &[u8]) -> Result<FrameHeader, WireError> {
    if h[..4] != magic {
        return Err(WireError::BadMagic);
    }
    let raw = &h[4..16];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(12);
    // Padding must be all NULs and the name plain ASCII letters.
    if raw[end..].iter().any(|b| *b != 0) || !raw[..end].iter().all(u8::is_ascii_lowercase) || end == 0 {
        return Err(WireError::UnknownCommand);
    }
    let command = String::from_utf8(raw[..end].to_vec()).map_err(|_| WireError::UnknownCommand)?;
    let limit = payload_limit(&command).ok_or(WireError::UnknownCommand)?;
    let len = u32::from_le_bytes(h[16..20].try_into().unwrap()) as usize;
    if len > limit {
        return Err(WireError::TooLarge);
    }
    Ok(FrameHeader { command, len, checksum: h[20..24].try_into().unwrap() })
}

/// Incremental frame reader: feed it whatever bytes a (possibly timing-out)
/// socket has, and it returns a message once a whole frame is in. A timeout in
/// the middle of a frame loses nothing, and a bad header is rejected as soon as
/// its 24 bytes arrive, before any payload is buffered.
pub struct FrameReader {
    magic: [u8; 4],
    buf: Vec<u8>,
    header: Option<FrameHeader>,
}

impl FrameReader {
    pub fn new(magic: [u8; 4]) -> Self {
        Self { magic, buf: Vec::new(), header: None }
    }

    /// Give the reader bytes that came from somewhere else (an async socket, a decrypter).
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Try to complete a frame from what is buffered. `Ok(None)`: need more bytes.
    pub fn next_message(&mut self) -> Result<Option<(Message, usize)>, WireError> {
        if self.header.is_none() {
            if self.buf.len() < HEADER_LEN {
                return Ok(None);
            }
            self.header = Some(parse_header(self.magic, &self.buf[..HEADER_LEN])?);
        }
        let h = self.header.as_ref().expect("set above");
        let total = HEADER_LEN + h.len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = &self.buf[HEADER_LEN..total];
        if sha256d(payload)[..4] != h.checksum {
            return Err(WireError::BadChecksum);
        }
        let msg = Message::decode(&h.command, payload)?;
        self.buf.drain(..total);
        self.header = None;
        Ok(Some((msg, total)))
    }

    /// Read what the stream has (one `read`), then try to complete a frame.
    /// Timeouts and interruptions are `Ok(None)`; end of stream is `Closed`.
    pub fn poll<R: Read>(&mut self, r: &mut R) -> Result<Option<(Message, usize)>, WireError> {
        if let Some(m) = self.next_message()? {
            return Ok(Some(m)); // a second frame may already be buffered
        }
        let want = match &self.header {
            Some(h) => (HEADER_LEN + h.len).saturating_sub(self.buf.len()).min(64 * 1024),
            None => (HEADER_LEN - self.buf.len().min(HEADER_LEN)).max(1) + 4096,
        };
        let mut chunk = vec![0u8; want.max(1)];
        match r.read(&mut chunk) {
            Ok(0) => Err(WireError::Closed),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                self.next_message()
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: [u8; 4] = [1, 2, 3, 4];

    fn roundtrip(m: Message) {
        let frame = encode_frame(MAGIC, &m);
        let mut fr = FrameReader::new(MAGIC);
        fr.buf.extend_from_slice(&frame);
        let (got, n) = fr.next_message().unwrap().unwrap();
        assert_eq!(got, m);
        assert_eq!(n, frame.len());
        assert!(fr.buf.is_empty());
    }

    #[test]
    fn every_message_roundtrips() {
        let item = InvItem { kind: InvKind::Tx, hash: [7; 32] };
        roundtrip(Message::Version(VersionMsg {
            protocol: 1,
            services: 0,
            time: 5,
            nonce: 9,
            genesis: [3; 32],
            height: 77,
            listen_port: 9000,
            relay: true,
            seen_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7))),
            user_agent: "nothings/0.1".into(),
        }));
        roundtrip(Message::Verack);
        roundtrip(Message::Ping(42));
        roundtrip(Message::Pong(42));
        roundtrip(Message::Inv(vec![item, InvItem { kind: InvKind::Nonblock, hash: [8; 32] }]));
        roundtrip(Message::GetData(vec![item]));
        roundtrip(Message::NotFound(vec![]));
        roundtrip(Message::GetHeaders { locator: vec![[1; 32], [2; 32]], stop: [0; 32] });
        let h = NonblockHeader { version: 1, prev: [1; 32], merkle_root: [2; 32], time: 3, bits: 4, nonce: 5 };
        roundtrip(Message::Headers(vec![h.clone(), h]));
        roundtrip(Message::GetAddr);
        let v4: SocketAddr = "45.33.1.9:8333".parse().unwrap();
        let v6: SocketAddr = "[2001:4860::8888]:9000".parse().unwrap();
        roundtrip(Message::Addr(vec![NetAddr { addr: v4, time: 1_800_000_000 }, NetAddr { addr: v6, time: 7 }]));
    }

    #[test]
    fn a_frame_split_into_single_bytes_still_decodes() {
        let frame = encode_frame(MAGIC, &Message::Inv(vec![InvItem { kind: InvKind::Tx, hash: [1; 32] }]));
        let mut fr = FrameReader::new(MAGIC);
        let mut got = None;
        for b in &frame {
            let mut one: &[u8] = std::slice::from_ref(b);
            if let Some(m) = fr.poll(&mut one).unwrap() {
                got = Some(m);
            }
        }
        assert!(matches!(got, Some((Message::Inv(_), _))));
    }

    #[test]
    fn two_frames_in_one_read_come_out_one_at_a_time() {
        let mut bytes = encode_frame(MAGIC, &Message::Ping(1));
        bytes.extend(encode_frame(MAGIC, &Message::Ping(2)));
        let mut fr = FrameReader::new(MAGIC);
        let mut src: &[u8] = &bytes;
        assert_eq!(fr.poll(&mut src).unwrap().unwrap().0, Message::Ping(1));
        let mut empty: &[u8] = &[];
        assert_eq!(fr.poll(&mut empty).unwrap().unwrap().0, Message::Ping(2));
    }

    fn frame_with(magic: [u8; 4], cmd: &[u8], len: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = magic.to_vec();
        let mut c = [0u8; 12];
        c[..cmd.len()].copy_from_slice(cmd);
        f.extend_from_slice(&c);
        f.extend_from_slice(&len.to_le_bytes());
        f.extend_from_slice(&sha256d(payload)[..4]);
        f.extend_from_slice(payload);
        f
    }

    fn feed(bytes: &[u8]) -> Result<Option<(Message, usize)>, WireError> {
        let mut fr = FrameReader::new(MAGIC);
        fr.buf.extend_from_slice(bytes);
        fr.next_message()
    }

    #[test]
    fn hostile_frames_are_rejected_early() {
        assert!(matches!(feed(&frame_with([9, 9, 9, 9], b"ping", 8, &[0; 8])), Err(WireError::BadMagic)));
        assert!(matches!(feed(&frame_with(MAGIC, b"bogus", 0, &[])), Err(WireError::UnknownCommand)));
        assert!(matches!(feed(&frame_with(MAGIC, b"PING", 8, &[0; 8])), Err(WireError::UnknownCommand)));
        // A claimed 100 MB "ping" is refused from the header alone, no payload needed.
        assert!(matches!(feed(&frame_with(MAGIC, b"ping", 100_000_000, &[])[..HEADER_LEN]), Err(WireError::TooLarge)));
        assert!(matches!(feed(&frame_with(MAGIC, b"nonblock", 8_200_000, &[])[..HEADER_LEN]), Err(WireError::TooLarge)));
        // Bad checksum.
        let mut f = frame_with(MAGIC, b"ping", 8, &[1; 8]);
        f[HEADER_LEN] ^= 1;
        assert!(matches!(feed(&f), Err(WireError::BadChecksum)));
        // Trailing bytes inside the payload, a count that cannot fit, an unknown inventory kind.
        assert!(matches!(feed(&frame_with(MAGIC, b"verack", 1, &[0])), Err(WireError::TooLarge)), "verack carries no payload at all");
        assert!(matches!(feed(&frame_with(MAGIC, b"inv", 2, &[0, 9])), Err(WireError::Malformed(_))), "trailing byte after an empty list");
        let mut huge_count = vec![0xfe];
        huge_count.extend_from_slice(&4_000_000_000u32.to_le_bytes());
        assert!(matches!(feed(&frame_with(MAGIC, b"inv", huge_count.len() as u32, &huge_count)), Err(WireError::Malformed(_))));
        let mut bad_kind = vec![1u8, 9];
        bad_kind.extend_from_slice(&[0; 32]);
        assert!(matches!(feed(&frame_with(MAGIC, b"inv", bad_kind.len() as u32, &bad_kind)), Err(WireError::Malformed(_))));
        // A non-minimal varint is not accepted either.
        let nonminimal = [0xfd, 0x01, 0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(feed(&frame_with(MAGIC, b"inv", nonminimal.len() as u32, &nonminimal)), Err(WireError::Malformed(_))));
    }

    fn xorshift(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    /// Mutated and random input to every parser: errors are fine, panics and hangs are not.
    #[test]
    fn mutated_frames_and_random_payloads_never_panic() {
        let h = NonblockHeader { version: 1, prev: [1; 32], merkle_root: [2; 32], time: 3, bits: 4, nonce: 5 };
        let v4: SocketAddr = "45.33.1.9:8333".parse().unwrap();
        let samples = vec![
            Message::Version(VersionMsg {
                protocol: 1,
                services: 0,
                time: 5,
                nonce: 9,
                genesis: [3; 32],
                height: 77,
                listen_port: 9000,
                relay: true,
                seen_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7))),
                user_agent: "nothings/0.1".into(),
            }),
            Message::Verack,
            Message::Ping(7),
            Message::Inv(vec![InvItem { kind: InvKind::Tx, hash: [7; 32] }; 3]),
            Message::GetData(vec![InvItem { kind: InvKind::Nonblock, hash: [8; 32] }]),
            Message::GetHeaders { locator: vec![[1; 32], [2; 32]], stop: [0; 32] },
            Message::Headers(vec![h.clone(), h]),
            Message::GetAddr,
            Message::Addr(vec![NetAddr { addr: v4, time: 9 }; 4]),
        ];
        let mut rng = xorshift(0x1234_5678_9abc_def1);
        let mut decoded_ok = 0u32;
        for round in 0..4_000u32 {
            let m = &samples[(rng() as usize) % samples.len()];
            let mut frame = encode_frame(MAGIC, m);
            match rng() % 4 {
                0 => {
                    for _ in 0..1 + rng() % 8 {
                        let i = (rng() as usize) % frame.len();
                        frame[i] ^= 1 << (rng() % 8);
                    }
                }
                1 => frame.truncate((rng() as usize) % frame.len()),
                2 => frame.extend((0..rng() % 64).map(|_| rng() as u8)),
                _ => {
                    // random payload under a real command name
                    let cmd = m.command();
                    let payload: Vec<u8> = (0..rng() % 400).map(|_| rng() as u8).collect();
                    let _ = Message::decode(cmd, &payload);
                    continue;
                }
            }
            let mut fr = FrameReader::new(MAGIC);
            fr.buf.extend_from_slice(&frame);
            // Drain: at most a few frames can be in there; none may panic.
            for _ in 0..4 {
                match fr.next_message() {
                    Ok(Some(_)) => decoded_ok += 1,
                    Ok(None) | Err(_) => break,
                }
            }
            assert!(fr.buf.len() <= frame.len(), "round {round}: the reader invented bytes");
        }
        assert!(decoded_ok > 0, "some mutations leave a valid frame: the harness is really decoding");
        // A stream of pure noise in awkward chunk sizes.
        let noise: Vec<u8> = (0..200_000).map(|_| rng() as u8).collect();
        let mut fr = FrameReader::new(MAGIC);
        let mut src: &[u8] = &noise;
        for _ in 0..2_000 {
            if fr.poll(&mut src).is_err() {
                break;
            }
        }
        assert!(fr.buf.len() < HEADER_LEN + payload_limit("nonblock").unwrap() + 70_000, "buffer stays within the largest allowed frame");
    }

    #[test]
    fn too_many_addresses_are_refused() {
        let list: Vec<NetAddr> = (0..=MAX_ADDRS).map(|i| NetAddr { addr: SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, (i / 250) as u8, (i % 250) as u8)), 8333), time: 1 }).collect();
        assert!(matches!(feed(&encode_frame(MAGIC, &Message::Addr(list))), Err(WireError::Malformed(_)) | Err(WireError::TooLarge)));
    }

    #[test]
    fn too_many_items_and_a_long_user_agent_are_refused() {
        let items: Vec<InvItem> = (0..=MAX_INV_ITEMS).map(|i| InvItem { kind: InvKind::Tx, hash: [(i % 251) as u8; 32] }).collect();
        // One item over the limit: the payload is small enough for the frame limit
        // (limit counts MAX items plus header slack), so the count check must catch it.
        let frame = encode_frame(MAGIC, &Message::Inv(items));
        assert!(matches!(feed(&frame), Err(WireError::Malformed(_)) | Err(WireError::TooLarge)));
        let long = Message::Version(VersionMsg {
            protocol: 1,
            services: 0,
            time: 0,
            nonce: 0,
            genesis: [0; 32],
            height: 0,
            listen_port: 0,
            relay: false,
            seen_ip: None,
            user_agent: "x".repeat(MAX_USER_AGENT + 1),
        });
        assert!(matches!(feed(&encode_frame(MAGIC, &long)), Err(WireError::Malformed(_))));
    }
}
