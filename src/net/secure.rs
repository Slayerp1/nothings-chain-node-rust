//! Encrypted, POST-QUANTUM-hybrid transport: Noise `XXhfs` from the `snow` library
//! (X25519 plus an ML-KEM-1024 key exchange, ChaCha20-Poly1305, BLAKE2s), with the
//! network magic in the prologue (a peer of another network fails the handshake).
//! See `pq.rs` for how the KEM is plugged in.
//!
//! What this gives:
//! * **Confidentiality against recording.** The session keys depend on BOTH X25519
//!   and ML-KEM-1024, so traffic recorded today stays unreadable even if a quantum
//!   computer later breaks X25519 ("harvest now, decrypt later"). The symmetric part
//!   is ChaCha20-Poly1305 with 256-bit keys.
//! * **Integrity within a session**: a record that is altered, replayed, dropped or
//!   reordered fails authentication.
//!
//! What it does NOT give, and the reason it must not be read as more:
//! * **It does not tell you who is on the other end.** Noise XX exchanges static keys
//!   but there is no certificate authority and nothing makes a node trust a key the
//!   first time it sees it. An attacker who sits on the path from the first byte can
//!   run one handshake with each side and relay between them (tested: two nodes sync
//!   through such a relay). The only defence is to PIN the key you expect: the node
//!   compares the static key after the handshake for anchors and for peers added with
//!   a pinned key, and drops on mismatch. Everything else is trust on nothing.
//! * Against an attacker with a quantum computer who is on the path DURING the
//!   handshake, even pinning does not help: the static keys are X25519.
//!
//! Wire format after the handshake: a sequence of records `len u16 BE | ciphertext`
//! (at most 65 535 bytes each, the Noise limit); a plaintext frame larger than one
//! record is split across several. The nonce is a per-direction counter.

use super::pq;
use snow::{Builder, StatelessTransportState};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

/// `hfs` = hybrid forward secrecy; the "Kyber1024" slot carries ML-KEM-1024 (FIPS 203).
const NOISE_PARAMS: &str = "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s";
const MAX_RECORD: usize = 65_535;
const TAG_LEN: usize = 16;
const MAX_PLAIN: usize = MAX_RECORD - TAG_LEN;
/// The hybrid handshake carries an ML-KEM-1024 public key (1568 bytes) in the first
/// message and a ciphertext (1568 bytes) in the second, so about 3.3 KB in total.
const MAX_HANDSHAKE_MSG: usize = 8_192;

#[derive(Debug, Error)]
pub enum SecureError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("noise handshake failed: {0}")]
    Handshake(String),
    #[error("handshake timed out")]
    Timeout,
}

fn hs_err(e: snow::Error) -> SecureError {
    SecureError::Handshake(e.to_string())
}

/// A node's long-term key pair (X25519). Generate once and keep it, or let the
/// node make a fresh one at every start.
#[derive(Clone)]
pub struct Identity {
    private: [u8; 32],
    pub public: [u8; 32],
}

impl Identity {
    /// Load the key from `path`, or create it there (mode 0600) the first time. A
    /// node that keeps its key keeps its identity across restarts, which is what
    /// makes pinning possible.
    pub fn load_or_create(path: &std::path::Path) -> std::io::Result<Identity> {
        if let Ok(b) = std::fs::read(path) {
            let bytes: [u8; 64] = b.try_into().map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "identity file must be 64 bytes"))?;
            return Ok(Identity::from_bytes(&bytes));
        }
        let id = Identity::generate();
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(path)?;
        f.write_all(&id.to_bytes())?;
        f.sync_all()?;
        Ok(id)
    }

    pub fn generate() -> Identity {
        let kp = Builder::with_resolver(NOISE_PARAMS.parse().expect("valid noise params"), pq::resolver()).generate_keypair().expect("keypair");
        Identity { private: kp.private.try_into().expect("32 bytes"), public: kp.public.try_into().expect("32 bytes") }
    }

    /// 64 bytes: private key then public key (for storing in a file with mode 0600).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut o = [0u8; 64];
        o[..32].copy_from_slice(&self.private);
        o[32..].copy_from_slice(&self.public);
        o
    }

    pub fn from_bytes(b: &[u8; 64]) -> Identity {
        Identity { private: b[..32].try_into().unwrap(), public: b[32..].try_into().unwrap() }
    }
}

fn prologue(magic: [u8; 4]) -> Vec<u8> {
    let mut p = magic.to_vec();
    p.extend_from_slice(b"nothings/noise/1");
    p
}

fn read_exact_until(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Result<(), SecureError> {
    let mut got = 0;
    while got < buf.len() {
        if Instant::now() >= deadline {
            return Err(SecureError::Timeout);
        }
        let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        stream.set_read_timeout(Some(left.min(Duration::from_millis(200))))?;
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(SecureError::Io(std::io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn send_hs(stream: &mut TcpStream, msg: &[u8]) -> Result<(), SecureError> {
    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(msg);
    stream.write_all(&out)?;
    Ok(())
}

fn recv_hs(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, SecureError> {
    let mut len = [0u8; 2];
    read_exact_until(stream, &mut len, deadline)?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_HANDSHAKE_MSG {
        return Err(SecureError::Handshake("handshake message too large".into()));
    }
    let mut body = vec![0u8; n];
    read_exact_until(stream, &mut body, deadline)?;
    Ok(body)
}

/// Both halves of an established channel.
pub struct Secured {
    pub reader: SecureReader,
    pub writer: SecureWriter,
    /// The other end's static public key (its identity).
    pub remote_static: [u8; 32],
}

/// Run the handshake on `stream` (the dialler is the initiator) and split the
/// result into a reading and a writing half. `timeout` bounds the whole handshake.
pub fn establish(stream: TcpStream, initiator: bool, id: &Identity, magic: [u8; 4], timeout: Duration) -> Result<Secured, SecureError> {
    establish_with(stream, initiator, id, magic, timeout, pq::resolver())
}

/// `establish` with a chosen crypto resolver (tests swap the KEM to prove it matters).
pub fn establish_with(mut stream: TcpStream, initiator: bool, id: &Identity, magic: [u8; 4], timeout: Duration, resolver: snow::resolvers::BoxedCryptoResolver) -> Result<Secured, SecureError> {
    let deadline = Instant::now() + timeout;
    let params = NOISE_PARAMS.parse().map_err(hs_err)?;
    let pro = prologue(magic);
    let builder = Builder::with_resolver(params, resolver).local_private_key(&id.private).map_err(hs_err)?.prologue(&pro).map_err(hs_err)?;
    let mut hs = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(hs_err)?;
    let mut buf = vec![0u8; MAX_HANDSHAKE_MSG];
    // XXhfs: -> e, e1 ; <- e, ee, ekem1, s, es ; -> s, se   (e1 = ML-KEM public key, ekem1 = ciphertext)
    let mut my_turn = initiator;
    while !hs.is_handshake_finished() {
        if my_turn {
            let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
            send_hs(&mut stream, &buf[..n])?;
        } else {
            let msg = recv_hs(&mut stream, deadline)?;
            hs.read_message(&msg, &mut buf).map_err(hs_err)?;
        }
        my_turn = !my_turn;
    }
    let remote_static: [u8; 32] = hs.get_remote_static().and_then(|k| k.try_into().ok()).ok_or_else(|| SecureError::Handshake("no remote static key".into()))?;
    let state = Arc::new(hs.into_stateless_transport_mode().map_err(hs_err)?);
    let read_half = stream.try_clone()?;
    Ok(Secured {
        reader: SecureReader { stream: read_half, state: state.clone(), nonce: 0, raw: Vec::new(), plain: Vec::new(), plain_pos: 0 },
        writer: SecureWriter { stream, state, nonce: 0 },
        remote_static,
    })
}

/// Encrypt `plain` into one or more `len | ciphertext` records, advancing `nonce`.
fn seal_records(state: &StatelessTransportState, nonce: &mut u64, plain: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plain.len() + (plain.len() / MAX_PLAIN + 1) * (2 + TAG_LEN));
    for chunk in plain.chunks(MAX_PLAIN) {
        let mut rec = vec![0u8; chunk.len() + TAG_LEN];
        let n = state.write_message(*nonce, chunk, &mut rec).map_err(|e| std::io::Error::other(e.to_string()))?;
        *nonce += 1;
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&rec[..n]);
    }
    Ok(out)
}

/// Decrypt the next complete record out of `raw` (consuming it). `Ok(None)`: not all of
/// it has arrived yet. A record that fails authentication is an error.
fn open_next(state: &StatelessTransportState, nonce: &mut u64, raw: &mut Vec<u8>) -> std::io::Result<Option<Vec<u8>>> {
    if raw.len() < 2 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if len < TAG_LEN {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "record shorter than its tag"));
    }
    if raw.len() < 2 + len {
        return Ok(None);
    }
    let mut plain = vec![0u8; len];
    let n = state.read_message(*nonce, &raw[2..2 + len], &mut plain).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "record failed authentication"))?;
    *nonce += 1;
    plain.truncate(n);
    raw.drain(..2 + len);
    Ok(Some(plain))
}

/// Decrypting reader: `read` returns plaintext, and a socket timeout in the middle of
/// a record loses nothing (the partial record stays buffered).
pub struct SecureReader {
    stream: TcpStream,
    state: Arc<StatelessTransportState>,
    nonce: u64,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
}

impl SecureReader {
    /// How long one `read` may wait for bytes before reporting a timeout.
    pub fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_read_timeout(d)
    }
}

impl Read for SecureReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.plain_pos < self.plain.len() {
                let n = out.len().min(self.plain.len() - self.plain_pos);
                out[..n].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                if self.plain_pos == self.plain.len() {
                    self.plain.clear();
                    self.plain_pos = 0;
                }
                return Ok(n);
            }
            if let Some(plain) = open_next(&self.state, &mut self.nonce, &mut self.raw)? {
                self.plain = plain;
                self.plain_pos = 0;
                continue;
            }
            let mut tmp = [0u8; 16 * 1024];
            match self.stream.read(&mut tmp) {
                Ok(0) => return Ok(0),
                Ok(n) => self.raw.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(e),
            }
        }
    }
}

/// Encrypting writer. Owned by exactly one thread (the nonce is a plain counter).
pub struct SecureWriter {
    stream: TcpStream,
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl SecureWriter {
    /// Encrypt `plain` (split into records as needed) and write it all.
    pub fn send(&mut self, plain: &[u8]) -> std::io::Result<()> {
        let out = seal_records(&self.state, &mut self.nonce, plain)?;
        self.stream.write_all(&out)
    }

    /// Write bytes that bypass encryption (tests of what a node does with a peer that does not encrypt).
    pub fn send_unencrypted(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(bytes)
    }
}

// ───────────── the same channel for tokio (many peers on few threads) ─────────────

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An established channel for an async task: the same handshake and records as
/// `Secured`, on tokio sockets.
pub struct AsyncSecured {
    pub reader: AsyncSecureReader,
    pub writer: AsyncSecureWriter,
    pub remote_static: [u8; 32],
}

pub struct AsyncSecureReader {
    half: tokio::net::tcp::OwnedReadHalf,
    state: Arc<StatelessTransportState>,
    nonce: u64,
    raw: Vec<u8>,
}

pub struct AsyncSecureWriter {
    half: tokio::net::tcp::OwnedWriteHalf,
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl AsyncSecureReader {
    /// Append the next decrypted record to `out`. Cancel-safe: dropping the future (a
    /// `select!` that went another way) loses no bytes, they stay buffered here.
    pub async fn read_plain(&mut self, out: &mut Vec<u8>) -> std::io::Result<()> {
        loop {
            if let Some(plain) = open_next(&self.state, &mut self.nonce, &mut self.raw)? {
                out.extend_from_slice(&plain);
                return Ok(());
            }
            if self.half.read_buf(&mut self.raw).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

impl AsyncSecureWriter {
    pub async fn send(&mut self, plain: &[u8]) -> std::io::Result<()> {
        let out = seal_records(&self.state, &mut self.nonce, plain)?;
        self.half.write_all(&out).await
    }
}

async fn read_exact_async(stream: &mut tokio::net::TcpStream, buf: &mut [u8]) -> Result<(), SecureError> {
    stream.read_exact(buf).await.map(|_| ()).map_err(SecureError::Io)
}

async fn recv_hs_async(stream: &mut tokio::net::TcpStream) -> Result<Vec<u8>, SecureError> {
    let mut len = [0u8; 2];
    read_exact_async(stream, &mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_HANDSHAKE_MSG {
        return Err(SecureError::Handshake("handshake message too large".into()));
    }
    let mut body = vec![0u8; n];
    read_exact_async(stream, &mut body).await?;
    Ok(body)
}

/// The handshake on a tokio socket; `timeout` bounds all of it.
pub async fn establish_async(stream: tokio::net::TcpStream, initiator: bool, id: &Identity, magic: [u8; 4], timeout: Duration) -> Result<AsyncSecured, SecureError> {
    tokio::time::timeout(timeout, establish_async_inner(stream, initiator, id, magic)).await.map_err(|_| SecureError::Timeout)?
}

async fn establish_async_inner(mut stream: tokio::net::TcpStream, initiator: bool, id: &Identity, magic: [u8; 4]) -> Result<AsyncSecured, SecureError> {
    let params = NOISE_PARAMS.parse().map_err(hs_err)?;
    let pro = prologue(magic);
    let builder = Builder::with_resolver(params, pq::resolver()).local_private_key(&id.private).map_err(hs_err)?.prologue(&pro).map_err(hs_err)?;
    let mut hs = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(hs_err)?;
    let mut buf = vec![0u8; MAX_HANDSHAKE_MSG];
    let mut my_turn = initiator;
    while !hs.is_handshake_finished() {
        if my_turn {
            let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
            let mut out = (n as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&buf[..n]);
            stream.write_all(&out).await?;
        } else {
            let msg = recv_hs_async(&mut stream).await?;
            hs.read_message(&msg, &mut buf).map_err(hs_err)?;
        }
        my_turn = !my_turn;
    }
    let remote_static: [u8; 32] = hs.get_remote_static().and_then(|k| k.try_into().ok()).ok_or_else(|| SecureError::Handshake("no remote static key".into()))?;
    let state = Arc::new(hs.into_stateless_transport_mode().map_err(hs_err)?);
    let (r, w) = stream.into_split();
    Ok(AsyncSecured { reader: AsyncSecureReader { half: r, state: state.clone(), nonce: 0, raw: Vec::new() }, writer: AsyncSecureWriter { half: w, state, nonce: 0 }, remote_static })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const MAGIC: [u8; 4] = [1, 2, 3, 4];

    fn pair(magic_client: [u8; 4], magic_server: [u8; 4]) -> (Result<Secured, SecureError>, Result<Secured, SecureError>, Identity, Identity) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (ci, si) = (Identity::generate(), Identity::generate());
        let si2 = si.clone();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            establish(s, false, &si2, magic_server, Duration::from_secs(3))
        });
        let c = establish(TcpStream::connect(addr).unwrap(), true, &ci, magic_client, Duration::from_secs(3));
        (c, server.join().unwrap(), ci, si)
    }

    #[test]
    fn both_ends_learn_each_others_keys_and_talk_in_both_directions() {
        let (c, s, ci, si) = pair(MAGIC, MAGIC);
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        assert_eq!(c.remote_static, si.public);
        assert_eq!(s.remote_static, ci.public);
        c.writer.send(b"hello server").unwrap();
        let mut got = [0u8; 12];
        s.reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello server");
        s.writer.send(b"hello client").unwrap();
        c.reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello client");
    }

    #[test]
    fn a_large_payload_is_split_into_records_and_reassembled() {
        let (c, s, ..) = pair(MAGIC, MAGIC);
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let d2 = data.clone();
        let t = std::thread::spawn(move || c.writer.send(&d2).unwrap());
        let mut got = vec![0u8; data.len()];
        s.reader.read_exact(&mut got).unwrap();
        t.join().unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn another_network_fails_the_handshake() {
        let (c, s, ..) = pair(MAGIC, [9, 9, 9, 9]);
        assert!(c.is_err() || s.is_err(), "different prologues must not agree");
    }

    #[test]
    fn plaintext_on_the_wire_is_not_visible_and_tampering_is_detected() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (ci, si) = (Identity::generate(), Identity::generate());
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            establish(s, false, &si, MAGIC, Duration::from_secs(3)).unwrap()
        });
        let mut c = establish(TcpStream::connect(addr).unwrap(), true, &ci, MAGIC, Duration::from_secs(3)).unwrap();
        let mut s = server.join().unwrap();
        // Build a record by hand, flip one ciphertext bit, send it.
        let secret = b"top secret payload";
        let mut rec = vec![0u8; secret.len() + TAG_LEN];
        let n = c.writer.state.write_message(c.writer.nonce, secret, &mut rec).unwrap();
        assert!(!rec[..n].windows(secret.len()).any(|w| w == secret), "ciphertext does not contain the plaintext");
        rec[3] ^= 1;
        let mut wire = (n as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&rec[..n]);
        c.writer.send_unencrypted(&wire).unwrap();
        let mut one = [0u8; 1];
        let err = s.reader.read(&mut one).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "a flipped bit is rejected, not delivered");
    }

    #[test]
    fn a_replayed_record_is_rejected() {
        let (c, s, ..) = pair(MAGIC, MAGIC);
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        // Capture the first record's bytes by building it the way `send` does, send it twice.
        let mut rec = vec![0u8; 5 + TAG_LEN];
        let n = c.writer.state.write_message(0, b"hello", &mut rec).unwrap();
        let mut wire = (n as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&rec[..n]);
        c.writer.send_unencrypted(&wire).unwrap();
        c.writer.send_unencrypted(&wire).unwrap(); // the same record again
        let mut got = [0u8; 5];
        s.reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
        let err = s.reader.read(&mut got).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "nonce counters make a replay fail authentication");
    }

    #[test]
    fn a_peer_that_does_not_speak_noise_fails_the_handshake_quickly() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let id = Identity::generate();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            establish(s, false, &id, MAGIC, Duration::from_millis(600)).err().is_some()
        });
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(server.join().unwrap(), "garbage is not a Noise handshake");
    }

    #[test]
    fn the_first_handshake_message_carries_an_ml_kem_public_key() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let _ = establish(TcpStream::connect(addr).unwrap(), true, &Identity::generate(), MAGIC, Duration::from_millis(500));
        });
        let (mut s, _) = l.accept().unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let n = u16::from_be_bytes(len) as usize;
        assert!(n >= pq::PUBLIC_KEY_LEN + 32, "message 1 is {n} bytes: an X25519 key alone would be 32");
        drop(s);
        t.join().unwrap();
    }

    /// A KEM that behaves exactly like ML-KEM-1024 except that its decapsulated secret is off by one bit.
    struct FlippedKem(pq::MlKem1024Kem);
    impl snow::types::Kem for FlippedKem {
        fn name(&self) -> &'static str {
            self.0.name()
        }
        fn pub_len(&self) -> usize {
            self.0.pub_len()
        }
        fn ciphertext_len(&self) -> usize {
            self.0.ciphertext_len()
        }
        fn shared_secret_len(&self) -> usize {
            self.0.shared_secret_len()
        }
        fn generate(&mut self, rng: &mut dyn snow::types::Random) {
            self.0.generate(rng)
        }
        fn pubkey(&self) -> &[u8] {
            self.0.pubkey()
        }
        fn encapsulate(&self, pk: &[u8], ss: &mut [u8], ct: &mut [u8]) -> Result<(usize, usize), snow::Error> {
            self.0.encapsulate(pk, ss, ct)
        }
        fn decapsulate(&self, ct: &[u8], ss: &mut [u8]) -> Result<usize, snow::Error> {
            let n = self.0.decapsulate(ct, ss)?;
            ss[0] ^= 1;
            Ok(n)
        }
    }
    struct FlippedResolver;
    impl snow::resolvers::CryptoResolver for FlippedResolver {
        fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
            None
        }
        fn resolve_dh(&self, _: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
            None
        }
        fn resolve_hash(&self, _: &snow::params::HashChoice) -> Option<Box<dyn snow::types::Hash>> {
            None
        }
        fn resolve_cipher(&self, _: &snow::params::CipherChoice) -> Option<Box<dyn snow::types::Cipher>> {
            None
        }
        fn resolve_kem(&self, _: &snow::params::KemChoice) -> Option<Box<dyn snow::types::Kem>> {
            Some(Box::new(FlippedKem(pq::MlKem1024Kem::new())))
        }
    }

    #[test]
    fn the_ml_kem_secret_really_feeds_the_session_keys() {
        // Same X25519 keys and exchanges on both sides, but ONE bit of the KEM secret differs
        // at the initiator: the handshake must fail. If ML-KEM were only decoration, it would not.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (ci, si) = (Identity::generate(), Identity::generate());
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            establish(s, false, &si, MAGIC, Duration::from_secs(2)).is_err()
        });
        let flipped: snow::resolvers::BoxedCryptoResolver = Box::new(snow::resolvers::FallbackResolver::new(Box::new(FlippedResolver), Box::new(snow::resolvers::DefaultResolver)));
        let client = establish_with(TcpStream::connect(addr).unwrap(), true, &ci, MAGIC, Duration::from_secs(2), flipped);
        assert!(client.is_err() || server.join().unwrap(), "a one-bit difference in the KEM secret must break the handshake");
        // And the unmodified pairing still works (the control).
        let (c, s, ..) = pair(MAGIC, MAGIC);
        assert!(c.is_ok() && s.is_ok());
    }

    #[test]
    fn random_bytes_never_panic_the_record_reader() {
        // A seeded stream of garbage after a real handshake: errors or EOF, never a panic or a hang.
        let mut seed = 0x9E3779B97F4A7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20 {
            let (c, s, ..) = pair(MAGIC, MAGIC);
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            let junk: Vec<u8> = (0..(1 + next() % 5_000)).map(|_| next() as u8).collect();
            c.writer.send_unencrypted(&junk).unwrap();
            drop(c);
            s.reader.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            let mut buf = [0u8; 256];
            // One read is enough: garbage must come back as an error or EOF, never as data.
            if let Ok(n) = s.reader.read(&mut buf) {
                assert_eq!(n, 0, "round {round}: garbage was delivered as plaintext");
            }
        }
    }

    #[test]
    fn a_classical_only_peer_cannot_complete_a_handshake_with_us() {
        // A client that still runs plain Noise XX (no KEM) against our hybrid responder.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let id = Identity::generate();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            establish(s, false, &id, MAGIC, Duration::from_millis(800)).err().is_some()
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let kp = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap()).generate_keypair().unwrap();
        let mut hs = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap()).local_private_key(&kp.private).unwrap().prologue(&prologue(MAGIC)).unwrap().build_initiator().unwrap();
        let mut buf = vec![0u8; 1024];
        let n = hs.write_message(&[], &mut buf).unwrap();
        send_hs(&mut c, &buf[..n]).unwrap();
        assert!(server.join().unwrap(), "a peer without the post-quantum exchange is refused, not downgraded");
    }

    #[tokio::test]
    async fn the_async_channel_talks_to_the_blocking_one_in_both_directions() {
        // A blocking client against an async responder (and the wire format is identical).
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (ci, si) = (Identity::generate(), Identity::generate());
        let si_pub = si.public;
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut ch = establish_async(s, false, &si, MAGIC, Duration::from_secs(3)).await.unwrap();
            let mut got = Vec::new();
            while got.len() < 300_000 {
                ch.reader.read_plain(&mut got).await.unwrap();
            }
            ch.writer.send(&got[..16]).await.unwrap();
            got.len()
        });
        let client = tokio::task::spawn_blocking(move || {
            let mut c = establish(TcpStream::connect(addr).unwrap(), true, &ci, MAGIC, Duration::from_secs(3)).unwrap();
            assert_eq!(c.remote_static, si_pub);
            let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
            c.writer.send(&data).unwrap();
            let mut back = [0u8; 16];
            c.reader.read_exact(&mut back).unwrap();
            assert_eq!(&back[..], &data[..16]);
        });
        client.await.unwrap();
        assert_eq!(server.await.unwrap(), 300_000);
    }

    #[tokio::test]
    async fn the_async_handshake_has_a_deadline() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let t = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            establish_async(s, false, &Identity::generate(), MAGIC, Duration::from_millis(300)).await.err().is_some()
        });
        let _silent = tokio::net::TcpStream::connect(addr).await.unwrap(); // connects and says nothing
        assert!(t.await.unwrap(), "a peer that never speaks cannot hold an async handshake open");
    }

    #[test]
    fn identity_roundtrips_through_bytes() {
        let id = Identity::generate();
        let again = Identity::from_bytes(&id.to_bytes());
        assert_eq!(again.public, id.public);
        assert_ne!(Identity::generate().public, id.public);
    }
}
