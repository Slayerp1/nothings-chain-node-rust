//! Mutation fuzzing that runs on stable Rust, on every platform, as part of `cargo test`.
//!
//! Everything a stranger can send us is thrown at the decoders and at the chain: random bytes,
//! and valid encodings with bits flipped, pieces cut out, repeated or inserted. The properties:
//! nothing panics, whatever decodes is canonical (re-encodes to the same bytes), a rejected
//! nonblock leaves the chain exactly as it was, and no accepted history ever holds more coins
//! than the subsidy schedule created.
//!
//! Deterministic: the same seed gives the same run. For a long campaign:
//! `FUZZ_ITERS=5000000 FUZZ_SEED=7 cargo test --release --test fuzz`.

mod common;
use common::{key, lock, sig_mut};
use nothings_chain::address;
use nothings_chain::chain::Chain;
use nothings_chain::genesis;
use nothings_chain::mempool::{Mempool, MempoolConfig};
use nothings_chain::net::wire::{FrameReader, Message, encode_frame};
use nothings_chain::nonblock::{Nonblock, NonblockHeader};
use nothings_chain::params::Params;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};

const NOW: u64 = 1_800_000_000;
const T0: u64 = NOW - 100_000;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// xorshift64*: small, seedable, good enough to drive mutations.
struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Rng {
        Rng((env("FUZZ_SEED", 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ salt) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut d = seed.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(8) {
            0 if !d.is_empty() => {
                let i = r.below(d.len());
                d[i] ^= 1 << r.below(8);
            }
            1 if !d.is_empty() => {
                let i = r.below(d.len());
                d[i] = [0x00, 0x01, 0x7f, 0x80, 0xfc, 0xfd, 0xfe, 0xff][r.below(8)];
            }
            2 => d.truncate(r.below(d.len() + 1)),
            3 => {
                let n = 1 + r.below(40);
                let extra = r.bytes(n);
                let i = r.below(d.len() + 1);
                d.splice(i..i, extra);
            }
            4 if !d.is_empty() => {
                let (a, b) = (r.below(d.len()), r.below(d.len()));
                let piece = d[a.min(b)..a.max(b)].to_vec();
                let i = r.below(d.len() + 1);
                d.splice(i..i, piece);
            }
            // a huge length prefix somewhere: allocations must not trust it
            5 if !d.is_empty() => {
                let i = r.below(d.len());
                let huge = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
                let n = 1 + r.below(huge.len());
                d.splice(i..i, huge[..n].iter().copied());
            }
            6 if d.len() >= 8 => {
                let i = r.below(d.len() - 7);
                let v = [0u64, 1, u64::MAX, u64::MAX / 2, 2_144_325_200_000_001][r.below(5)];
                d[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
            _ => {
                let n = r.below(200);
                d = r.bytes(n);
            }
        }
    }
    d
}

fn new_chain() -> (Chain, Params) {
    let p = Params::regtest();
    let mut g = genesis::build(&p, T0, b"fuzz genesis", 0);
    assert!(g.mine());
    (Chain::new(p.clone(), &g, NOW).unwrap(), p)
}

fn candidate(c: &Chain, p: &Params, txs: Vec<Transaction>, fees: u64) -> Nonblock {
    let h = c.height() + 1;
    let mut all = vec![Transaction::new_coinbase(h, vec![TxOut { value: p.subsidy(h) + fees, lock: lock(&key(1)) }])];
    all.extend(txs);
    let tip = c.tip_hash();
    let mut b = Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev: tip, merkle_root: [0; 32], time: T0 + h * 600, bits: c.next_bits(&tip).unwrap(), nonce: 0 }, txs: all };
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    assert!(b.mine());
    b
}

/// A chain with spendable coins, and a valid next nonblock that spends one of them.
fn funded() -> (Chain, Params, Nonblock) {
    let (mut c, p) = new_chain();
    let mut first = None;
    for _ in 0..p.coinbase_maturity + 2 {
        let b = candidate(&c, &p, vec![], 0);
        c.accept_nonblock(&b, NOW).unwrap();
        first.get_or_insert(b);
    }
    let cb = &first.unwrap().txs[0];
    let k = key(1);
    let value = cb.outputs[0].value;
    let mut tx = Transaction {
        version: Transaction::VERSION,
        inputs: vec![TxIn::key(OutPoint { txid: cb.txid(), vout: 0 }, k.public())],
        outputs: vec![TxOut { value: value / 2, lock: lock(&key(2)) }, TxOut { value: value / 2 - 500, lock: lock(&k) }],
        memo: b"fuzz".to_vec(),
        lock_time: 0,
    };
    tx.sign_input(0, &k, p.chain_id, &[cb.outputs[0].value]);
    let fee = value - tx.outputs.iter().map(|o| o.value).sum::<u64>();
    let next = candidate(&c, &p, vec![tx], fee);
    (c, p, next)
}

fn supply_ok(c: &Chain, p: &Params) {
    let held: u128 = c.utxo_entries().unwrap().iter().map(|(_, e)| u128::from(e.out.value)).sum();
    let created: u128 = (1..=c.height()).map(|h| u128::from(p.subsidy(h))).sum();
    assert!(held <= created, "{held} units exist but only {created} were ever created");
}

#[test]
fn transaction_and_nonblock_decoders() {
    let (_, _, block) = funded();
    let (tx, nb) = (block.txs[1].encode(), block.encode());
    let mut r = Rng::new(1);
    for _ in 0..env("FUZZ_ITERS", 20_000) {
        let d = mutate(&mut r, &tx);
        if let Ok(t) = Transaction::decode(&d) {
            assert_eq!(t.encode(), d, "non-canonical transaction accepted");
        }
        let d = mutate(&mut r, &nb);
        if let Ok(b) = Nonblock::decode(&d) {
            assert_eq!(b.encode(), d, "non-canonical nonblock accepted");
        }
    }
}

#[test]
fn wire_messages_and_frames() {
    let (c, p, block) = funded();
    let samples = [
        Message::Verack,
        Message::Ping(7),
        Message::GetHeaders { locator: vec![c.tip_hash(); 3], stop: [0; 32] },
        Message::Headers(vec![block.header.clone(); 3]),
        Message::Tx(block.txs[1].clone()),
        Message::Nonblock(block.clone()),
        Message::GetAddr,
        Message::Addr(vec![]),
        Message::Inv(vec![]),
    ];
    let commands = ["version", "verack", "ping", "pong", "inv", "getdata", "notfound", "getheaders", "headers", "tx", "nonblock", "getaddr", "addr", "nonsense"];
    let mut r = Rng::new(2);
    for _ in 0..env("FUZZ_ITERS", 20_000) {
        let m = &samples[r.below(samples.len())];
        let payload = mutate(&mut r, &m.payload());
        let command = if r.below(4) == 0 { commands[r.below(commands.len())] } else { m.command() };
        let _ = Message::decode(command, &payload);

        // The framed stream, fed in random pieces, with and without damage.
        let frame = encode_frame(p.magic, m);
        let stream = if r.below(3) == 0 { frame } else { mutate(&mut r, &frame) };
        let mut reader = FrameReader::new(p.magic);
        let mut rest = &stream[..];
        while !rest.is_empty() {
            let n = 1 + r.below(rest.len());
            reader.feed(&rest[..n]);
            rest = &rest[n..];
            match reader.next_message() {
                Ok(_) => {}
                Err(_) => break, // the node hangs up here
            }
        }
    }
}

#[test]
fn addresses() {
    let p = Params::mainnet();
    let good = address::encode(&p, &[9; 32]).into_bytes();
    let mut r = Rng::new(3);
    for _ in 0..env("FUZZ_ITERS", 20_000) {
        let s = String::from_utf8_lossy(&mutate(&mut r, &good)).into_owned();
        if let Ok(l) = address::decode(&p, &s) {
            assert_eq!(address::encode(&p, &l), s.trim(), "two spellings of one address");
        }
    }
}

/// Damaged nonblocks, re-mined so that they get past proof of work and reach the real rules.
#[test]
fn chain_survives_hostile_nonblocks() {
    let (mut c, p, good) = funded();
    let mut r = Rng::new(4);
    let iters = env("FUZZ_ITERS", 20_000) / 4;
    let mut reached_rules = 0u64;
    for _ in 0..iters {
        let mut b = if r.below(2) == 0 {
            // damage the structure: values, indexes, duplicates, signatures
            let mut b = good.clone();
            let t = r.below(b.txs.len());
            match r.below(7) {
                0 => {
                    let o = r.below(b.txs[t].outputs.len());
                    b.txs[t].outputs[o].value = [0, 1, u64::MAX, p.subsidy(1) * 3, r.next()][r.below(5)];
                }
                1 => {
                    let dup = b.txs[r.below(b.txs.len())].clone();
                    b.txs.push(dup);
                }
                2 if t > 0 => {
                    let i = b.txs[t].inputs[0].clone();
                    b.txs[t].inputs.push(i);
                }
                3 if t > 0 => b.txs[t].inputs[0].prevout.vout = r.next() as u32,
                4 if t > 0 => {
                    let n = sig_mut(&mut b.txs[t], 0).len();
                    sig_mut(&mut b.txs[t], 0)[r.below(n)] ^= 1 << r.below(8);
                }
                5 => {
                    let o = b.txs[t].outputs[0];
                    b.txs[t].outputs.push(o);
                }
                _ => b.header.time = r.next() % (NOW * 2),
            }
            b
        } else {
            match Nonblock::decode(&mutate(&mut r, &good.encode())) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };
        if b.txs.is_empty() {
            continue;
        }
        if r.below(8) != 0 {
            if let Some(root) = b.compute_merkle_root() {
                b.header.merkle_root = root;
            }
            if b.header.bits == good.header.bits && !b.mine() {
                continue;
            }
        }
        reached_rules += 1;
        let (tip, count) = (c.tip_hash(), c.utxo_count());
        match c.accept_nonblock(&b, NOW) {
            Err(_) => assert_eq!((c.tip_hash(), c.utxo_count()), (tip, count), "a rejected nonblock changed the chain"),
            Ok(_) => {
                supply_ok(&c, &p);
                if c.tip_hash() != tip {
                    (c, ..) = funded(); // start again from the same state
                }
            }
        }
    }
    assert!(reached_rules > iters / 4, "the fuzzer mostly produced noise");
    supply_ok(&c, &p);
}

#[test]
fn damaged_mempool_file() {
    let (c, p, block) = funded();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mempool.dat");
    let mut pool = Mempool::new(MempoolConfig::for_params(&p));
    pool.accept(&c, block.txs[1].clone(), NOW).unwrap();
    pool.save(&path).unwrap();
    let good = std::fs::read(&path).unwrap();
    let mut r = Rng::new(5);
    for _ in 0..env("FUZZ_ITERS", 20_000) / 40 {
        let mut d = mutate(&mut r, &good);
        // half the time with a correct checksum, so the damage reaches the parser
        if r.below(2) == 0 && d.len() > 32 {
            let body = d.len() - 32;
            let sum = nothings_chain::hash::sha256d(&d[..body]);
            d[body..].copy_from_slice(&sum);
        }
        std::fs::write(&path, &d).unwrap();
        let _ = Mempool::new(MempoolConfig::for_params(&p)).load(&path, &c, NOW);
    }
}
