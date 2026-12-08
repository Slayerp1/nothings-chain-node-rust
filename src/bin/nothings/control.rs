//! Commands to a running node from the same computer: `nothings status`, `send`, `stop`...
//!
//! The node listens on 127.0.0.1 only, on a port the system picks unless one is given. At
//! start it writes the port and a fresh random key to `<dir>/<network>/control.cookie`
//! (readable by the owner only) and deletes the file on exit. Whoever can read the cookie can
//! already read the wallet phrase in the same folder, so it grants nothing new.
//!
//! The key itself never goes over the connection. A command connects and sends one line
//! `2:nonce:proof TAB command TAB arguments...`, where the proof is a hash of the key, a
//! fresh random nonce and the command; the node refuses a nonce it has seen before, so a
//! copied request cannot be sent again. The answer is `ok` or `error` on the first line,
//! then `name TAB value` lines or rows of tab-separated fields, and last `proof TAB hash`: a
//! hash of the key, the nonce and the answer. The command side believes an `ok` only with
//! that proof, so another program that took the port of a node that has stopped (its cookie
//! still on disk) cannot pass for it.
//!
//! When the wallet file has a password, `quote` and `send` carry it as a last field
//! `pw:HEX`: sealed with ChaCha20-Poly1305 under a key made from the control key and the
//! request's nonce, so it never crosses the socket in the clear and is good for that one
//! request only.

use crate::{Net, load_wallet, read_locks};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use nothings_chain::address;
use nothings_chain::chain::UtxoEntry;
use nothings_chain::hash::Hash256;
use nothings_chain::hash::sha256;
use nothings_chain::mempool::{FeeSpeed, MempoolConfig};
use nothings_chain::miner::Miner;
use nothings_chain::net::node::Node;
use nothings_chain::pow::nonblock_work;
use nothings_chain::pst::Pst;
use nothings_chain::tx::{OutPoint, Transaction, TxIn, TxOut};
use nothings_chain::wallet::balance_of;
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How many recent nonblocks `history` looks through.
const HISTORY_BLOCKS: u64 = 150;
const MAX_LINE: u64 = 4096;
const MAX_ANSWER: u64 = 1 << 20;
const MAX_CONNECTIONS: usize = 8;
/// The whole first line must arrive within this: a program that opens connections and
/// sends nothing (or a byte at a time) cannot keep the slots from real commands.
const FIRST_LINE: Duration = Duration::from_secs(2);
/// Nonces remembered against replays.
const SEEN_NONCES: usize = 4096;
pub const MAX_MEMO: usize = 80;

#[derive(Clone)]
pub struct Ctx {
    pub node: Arc<Node>,
    pub net: Arc<Net>,
    pub dir: PathBuf,
    pub lock: Hash256,
    pub miner: Arc<Mutex<Option<Miner>>>,
    pub threads: usize,
    pub gpu: bool,
    pub started: u64,
    /// Set by `nothings stop`; the main loop watches it.
    pub stop: Arc<tokio::sync::Notify>,
}

pub fn cookie_path(dir: &Path, net: &Net) -> PathBuf {
    dir.join(net.name).join("control.cookie")
}

pub struct Server {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    addr: SocketAddr,
    cookie: PathBuf,
}

impl Server {
    pub fn stop(self) {
        let _ = std::fs::remove_file(&self.cookie);
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1)); // wake the accept loop
        let _ = self.handle.join();
    }
}

fn random_key() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("system randomness");
    hex(&b)
}

/// Compare without leaking where the first difference is.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Proof that `side` knows the key, bound to the nonce and to what it sends.
fn proof(side: &str, key: &str, nonce: &str, text: &str) -> String {
    let mut m = Vec::with_capacity(64 + key.len() + nonce.len() + text.len());
    m.extend_from_slice(b"nothings control v2\0");
    for part in [side, key, nonce, text] {
        m.extend_from_slice(&(part.len() as u64).to_le_bytes());
        m.extend_from_slice(part.as_bytes());
    }
    hex(&sha256(&m))
}

/// The one-request key that seals a password between the command and the node.
fn wire_key(key: &str, nonce: &str) -> ChaCha20Poly1305 {
    let mut m = Vec::new();
    m.extend_from_slice(b"nothings control v2 secret\0");
    for part in [key, nonce] {
        m.extend_from_slice(&(part.len() as u64).to_le_bytes());
        m.extend_from_slice(part.as_bytes());
    }
    let k = Zeroizing::new(sha256(&m));
    ChaCha20Poly1305::new_from_slice(&k[..]).expect("32-byte key")
}

/// `pw:HEX` for a request with `nonce`. The key is new for every nonce, so a zero cipher
/// nonce is never used twice.
fn hide(key: &str, nonce: &str, secret: &str) -> String {
    let sealed = wire_key(key, nonce).encrypt(&Nonce::default(), secret.as_bytes()).expect("encrypt");
    format!("pw:{}", hex(&sealed))
}

fn unhide(key: &str, nonce: &str, field: &str) -> Option<Zeroizing<String>> {
    let h = field.strip_prefix("pw:")?;
    if !h.len().is_multiple_of(2) || h.len() > 2048 {
        return None;
    }
    let bytes: Vec<u8> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect::<Option<_>>()?;
    let plain = Zeroizing::new(wire_key(key, nonce).decrypt(&Nonce::default(), bytes.as_slice()).ok()?);
    Some(Zeroizing::new(String::from_utf8(plain.to_vec()).ok()?))
}

/// One line, all of it before `deadline` and at most `MAX_LINE` bytes.
fn read_line_by(s: &mut TcpStream, deadline: Instant) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 512];
    loop {
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        s.set_read_timeout(Some(left)).ok()?;
        let n = s.read(&mut byte).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&byte[..n]);
        if let Some(end) = buf.iter().position(|b| *b == b'\n') {
            buf.truncate(end + 1);
            return String::from_utf8(buf).ok();
        }
        if buf.len() as u64 >= MAX_LINE {
            return None;
        }
    }
}

pub fn serve(ctx: Ctx, port: u16) -> std::io::Result<Server> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let addr = listener.local_addr()?;
    let key = random_key();
    let cookie = cookie_path(&ctx.dir, &ctx.net);
    let _ = std::fs::remove_file(&cookie); // left over from a node that did not exit cleanly
    crate::private_file(&cookie, &format!("{}\n{key}\n", addr.port()))?;
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let seen: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = conn else { continue };
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                active.fetch_sub(1, Ordering::SeqCst);
                // Say so rather than hang up without a word (an error needs no proof: it
                // cannot make anyone believe that something was done).
                let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                let _ = stream.write_all(b"error\nthe node is busy with other commands; try again in a moment\n");
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            }
            let (ctx, active, key, seen) = (ctx.clone(), active.clone(), key.clone(), seen.clone());
            std::thread::spawn(move || {
                handle(stream, &ctx, &key, &seen);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
        drop(ctx); // release the miner handle before shutdown takes it
    });
    Ok(Server { stop, handle, addr, cookie })
}

fn handle(mut s: TcpStream, ctx: &Ctx, key: &str, seen: &Mutex<VecDeque<String>>) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let Some(line) = read_line_by(&mut s, Instant::now() + FIRST_LINE) else {
        let _ = s.shutdown(Shutdown::Both);
        return;
    };
    let line = line.trim_end_matches(['\r', '\n']);
    let (head, command) = line.split_once('\t').unwrap_or((line, ""));
    let auth = head.strip_prefix("2:").and_then(|r| r.split_once(':'));
    let (nonce, answer) = match auth {
        None => ("", Err("this command comes from another version of nothings than the running node; use the same version for both".to_string())),
        Some((nonce, p)) if nonce.len() < 16 || nonce.len() > 64 || !same(p, &proof("client", key, nonce, command)) => {
            std::thread::sleep(Duration::from_millis(200)); // slows down guessing; the key is 256 bits anyway
            (nonce, Err("wrong key: is this the node of another data folder?".to_string()))
        }
        Some((nonce, _)) => {
            let fresh = {
                let mut seen = seen.lock().unwrap();
                let fresh = !seen.iter().any(|n| n == nonce);
                if fresh {
                    seen.push_back(nonce.to_string());
                    if seen.len() > SEEN_NONCES {
                        seen.pop_front();
                    }
                }
                fresh
            };
            if fresh {
                let mut fields: Vec<&str> = if command.is_empty() { Vec::new() } else { command.split('\t').collect() };
                let password = match fields.last() {
                    Some(last) if last.starts_with("pw:") => {
                        let pw = unhide(key, nonce, last);
                        fields.pop();
                        Some(pw)
                    }
                    _ => None,
                };
                match password {
                    Some(None) => (nonce, Err("the wallet password did not arrive intact; try again".to_string())),
                    Some(Some(pw)) => (nonce, run(ctx, &fields, Some(&pw))),
                    None => (nonce, run(ctx, &fields, None)),
                }
            } else {
                (nonce, Err("this request was already used once; nothing was done".to_string()))
            }
        }
    };
    let body = match answer {
        Ok(body) => format!("ok\n{body}"),
        Err(e) => format!("error\n{}\n", e.replace('\n', " ")),
    };
    let text = format!("{body}proof\t{}\n", proof("node", key, nonce, &body));
    let _ = s.write_all(text.as_bytes());
    let _ = s.shutdown(Shutdown::Both);
}

fn run(ctx: &Ctx, f: &[&str], password: Option<&str>) -> Result<String, String> {
    let speed = |s: &str| FeeSpeed::parse(s).ok_or_else(|| format!("fee: write slow, normal, fast or a number of units per 1000 bytes, not {s:?}"));
    match f {
        ["status"] => Ok(status(ctx)),
        ["peers"] => Ok(peers(ctx)),
        ["history", n] => Ok(history(ctx, n.parse::<usize>().map_err(|_| "history takes a number")?.clamp(1, 60))),
        ["mining", on @ ("on" | "off")] => {
            set_mining(ctx, *on == "on");
            Ok(String::new())
        }
        ["quote", to, amount, memo] => pay(ctx, to, amount, memo, None, FeeSpeed::Normal, password),
        ["quote", to, amount, memo, fee] => pay(ctx, to, amount, memo, None, speed(fee)?, password),
        ["send", to, amount, memo, max_fee] => pay(ctx, to, amount, memo, Some(max_fee.parse::<u64>().map_err(|_| "bad fee limit")?), FeeSpeed::Normal, password),
        ["send", to, amount, memo, max_fee, fee] => pay(ctx, to, amount, memo, Some(max_fee.parse::<u64>().map_err(|_| "bad fee limit")?), speed(fee)?, password),
        ["flood", count, targets @ ..] if !targets.is_empty() => {
            let count = count.parse::<usize>().map_err(|_| "flood takes a number of payments")?;
            let targets = targets.iter().map(|t| address::decode(&ctx.net.params, t).map_err(|e| format!("address {t}: {e}"))).collect::<Result<Vec<_>, _>>()?;
            flood(ctx, count, &targets)
        }
        ["stop"] => {
            ctx.stop.notify_one();
            Ok(String::new())
        }
        _ => Err("unknown command (this node may be an older version)".into()),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn work_f64(bits: u32) -> f64 {
    nonblock_work(bits).to_u64_digits().iter().rev().fold(0.0, |a, d| a * 18_446_744_073_709_551_616.0 + *d as f64)
}

fn my_locks(ctx: &Ctx) -> Vec<Hash256> {
    read_locks(&ctx.dir, &ctx.net, ctx.lock)
}

/// Read through the address index: the cost does not grow with the size of the UTXO set.
fn my_utxos(ctx: &Ctx, locks: &[Hash256]) -> Vec<(OutPoint, UtxoEntry)> {
    ctx.node.with_chain(|pc| pc.chain().utxos_for(locks).unwrap_or_default())
}

fn reserved(ctx: &Ctx, utxos: &[(OutPoint, UtxoEntry)]) -> HashSet<OutPoint> {
    ctx.node.with_mempool(|m| utxos.iter().filter(|(op, _)| m.spender_of(op).is_some()).map(|(op, _)| *op).collect())
}

fn status(ctx: &Ctx) -> String {
    let (tip, height, tip_time, bits, votes) = ctx.node.with_chain(|pc| {
        let c = pc.chain();
        let tip = c.tip_hash();
        (tip, c.height(), c.nonblock(&tip).map_or(0, |nb| nb.header.time), c.next_bits(&tip).unwrap_or(0), c.unknown_votes(100))
    });
    let (pool, fee_rate) = ctx.node.with_mempool(|m| (m.len(), m.estimate_fee_rate(1)));
    let locks = my_locks(ctx);
    let utxos = my_utxos(ctx, &locks);
    let bal = balance_of(&locks, &utxos, &reserved(ctx, &utxos), height + 1, ctx.net.params.coinbase_maturity);
    let out = ctx.node.outbound_count();
    let mut s = String::new();
    let mut put = |k: &str, v: String| s.push_str(&format!("{k}\t{v}\n"));
    put("network", ctx.net.name.into());
    put("version", crate::cli::VERSION.into());
    put("started", ctx.started.to_string());
    put("height", height.to_string());
    put("tip", tip.iter().rev().map(|x| format!("{x:02x}")).collect());
    put("tip_time", tip_time.to_string());
    put("peers_out", out.to_string());
    put("peers_in", ctx.node.peer_count().saturating_sub(out).to_string());
    put("peers_blocks_only", ctx.node.block_relay_peers().to_string());
    put("reachable_at", ctx.node.advertised().map_or_else(|| "-".to_string(), |a| a.to_string()));
    put("mempool", pool.to_string());
    put("fee_per_kb", fee_rate.to_string());
    put("address", address::encode(&ctx.net.params, &ctx.lock));
    put("addresses", locks.len().to_string());
    put("spendable", bal.spendable.to_string());
    put("immature", bal.immature.to_string());
    put("unknown_votes", votes.to_string());
    let guard = ctx.miner.lock().unwrap();
    if let Some(m) = guard.as_ref() {
        let rate = m.hashrate();
        put("mining", "on".into());
        put("hashrate", format!("{rate:.0}"));
        put("found", m.stats.found.load(Ordering::Relaxed).to_string());
        put("stale", m.stats.stale.load(Ordering::Relaxed).to_string());
        if rate > 1.0 && bits != 0 {
            put("eta", format!("{:.0}", work_f64(bits) / rate));
        }
    } else {
        put("mining", "off".into());
    }
    s
}

fn peers(ctx: &Ctx) -> String {
    let mut list = ctx.node.peers();
    list.sort_by_key(|(a, _, inbound)| (*inbound, *a));
    let mut out: String = list.iter().map(|(a, h, inbound)| format!("peer\t{a}\t{h}\t{}\n", if *inbound { "in" } else { "out" })).collect();
    let now = crate::now();
    for b in ctx.node.recent_bans().iter().filter(|b| b.until > now) {
        out.push_str(&format!("ban\t{}\t{}\t{}\t{}\n", b.ip, b.at, b.until, b.why));
    }
    out
}

/// Price (and with `max_fee`, send) a payment from this wallet. The phrase is in memory only
/// inside this function.
fn pay(ctx: &Ctx, to: &str, amount: &str, memo: &str, max_fee: Option<u64>, speed: FeeSpeed, password: Option<&str>) -> Result<String, String> {
    let to = address::decode(&ctx.net.params, to.trim()).map_err(|e| format!("address: {e}"))?;
    let amount = crate::cli::parse_amount(amount).filter(|a| *a > 0).ok_or("amount: write a number like 1.5 (up to 8 decimals)")?;
    if memo.len() > MAX_MEMO || memo.chars().any(char::is_control) {
        return Err(format!("memo: at most {MAX_MEMO} bytes of plain text"));
    }
    let wallet = load_wallet(&ctx.dir, password)?;
    let (utxos, height) = (my_utxos(ctx, &my_locks(ctx)), ctx.node.with_chain(|pc| pc.chain().height()));
    let (rate, dust) = (ctx.node.with_mempool(|m| m.fee_rate_for(speed)), MempoolConfig::for_params(&ctx.net.params).dust_limit);
    let (tx, fee) = wallet.build_send(&ctx.net.params, &utxos, &reserved(ctx, &utxos), height + 1, to, amount, rate, dust, memo.as_bytes()).map_err(|e| e.to_string())?;
    drop(wallet);
    let size = tx.encode().len();
    let Some(limit) = max_fee else {
        return Ok(format!("fee\t{fee}\nsize\t{size}\nrate\t{rate}\n"));
    };
    if fee > limit {
        return Err(format!("the fee went up to {} since you were asked; nothing was sent, run the command again", crate::cli::coins(fee)));
    }
    let acc = ctx.node.submit_tx(tx).map_err(|e| format!("the network refused it: {e}"))?;
    Ok(format!("txid\t{}\nfee\t{}\nsize\t{size}\n", hex(&acc.txid), acc.fee))
}

/// Children one split transaction may have (the mempool allows 25 descendants).
const FLOOD_FANOUT: usize = 20;
/// What each flood payment carries, in units (0.001 coin).
const FLOOD_PIECE: u64 = 100_000;
/// Upper bound on the bytes one hybrid signature adds to an input.
const SIGNATURE_BYTES: usize = nothings_chain::keys::SIG_BYTES + 16;

/// Test network only: send `count` small payments to `targets` in turn, as fast as this node
/// can sign them. Mature coins of the first address are split into pieces of 0.001 coin,
/// twenty per split transaction, and every piece is paid on at once (a child of its split).
fn flood(ctx: &Ctx, count: usize, targets: &[Hash256]) -> Result<String, String> {
    if ctx.net.name != "regtest" {
        return Err("flood runs on the test network only".into());
    }
    let count = count.clamp(1, 50_000);
    let started = std::time::Instant::now();
    let wallet = load_wallet(&ctx.dir, None)?;
    let (me, pk) = (wallet.lock_at(0), wallet.public_key(0));
    let rate = ctx.node.with_mempool(|m| m.estimate_fee_rate(1)).max(MempoolConfig::for_params(&ctx.net.params).min_fee_per_kb);
    let fee_for = |unsigned: usize, inputs: usize| ((unsigned + inputs * SIGNATURE_BYTES) as u64 * rate).div_ceil(1000) + 1;
    let height = ctx.node.with_chain(|pc| pc.chain().height());
    let utxos = my_utxos(ctx, &[me]);
    let busy = reserved(ctx, &utxos);
    let maturity = ctx.net.params.coinbase_maturity;
    let mut coins: Vec<(OutPoint, u64)> =
        utxos.iter().filter(|(op, e)| !busy.contains(op) && !(e.coinbase && (height + 1).saturating_sub(e.height) < maturity)).map(|(op, e)| (*op, e.out.value)).collect();
    coins.sort_by_key(|(_, v)| std::cmp::Reverse(*v)); // popped smallest first: big coins stay whole
    let (mut sent, mut splits, mut bytes, mut refused) = (0usize, 0usize, 0usize, None::<String>);
    let mut next_target = 0;
    'outer: while sent < count {
        let Some((coin, value)) = coins.pop() else { break };
        let pieces = FLOOD_FANOUT.min(count - sent);
        let mut split = Transaction {
            version: Transaction::VERSION,
            inputs: vec![TxIn::key(coin, pk.clone())],
            outputs: vec![TxOut { value: FLOOD_PIECE, lock: me }; pieces],
            memo: b"flood".to_vec(),
            lock_time: 0,
        };
        split.outputs.push(TxOut { value: 0, lock: me });
        let fee = fee_for(split.encode().len(), 1);
        let Some(rest) = value.checked_sub(FLOOD_PIECE * pieces as u64 + fee) else { continue };
        split.outputs.last_mut().expect("change").value = rest;
        if rest < MempoolConfig::for_params(&ctx.net.params).dust_limit {
            split.outputs.pop();
        }
        let mut pst = Pst { tx: split, amounts: vec![value] };
        wallet.sign_pst(&mut pst, &ctx.net.params);
        let split_id = pst.tx.txid();
        bytes += pst.tx.encode().len();
        if let Err(e) = ctx.node.submit_tx(pst.tx) {
            refused.get_or_insert(format!("split: {e}"));
            continue;
        }
        splits += 1;
        let mut pays: Vec<Pst> = (0..pieces as u32)
            .map(|vout| {
                let to = targets[next_target % targets.len()];
                next_target += 1;
                let mut pay = Transaction {
                    version: Transaction::VERSION,
                    inputs: vec![TxIn::key(OutPoint { txid: split_id, vout }, pk.clone())],
                    outputs: vec![TxOut { value: 0, lock: to }],
                    memo: Vec::new(),
                    lock_time: 0,
                };
                pay.outputs[0].value = FLOOD_PIECE - fee_for(pay.encode().len(), 1);
                Pst { tx: pay, amounts: vec![FLOOD_PIECE] }
            })
            .collect();
        // One payment has one input, so sign the payments themselves on every core: an
        // SLH-DSA signature takes a good part of a second.
        let per_thread = pays.len().div_ceil(std::thread::available_parallelism().map_or(1, |n| n.get())).max(1);
        std::thread::scope(|s| {
            for chunk in pays.chunks_mut(per_thread) {
                let (wallet, params) = (&wallet, &ctx.net.params);
                s.spawn(move || chunk.iter_mut().for_each(|p| _ = wallet.sign_pst(p, params)));
            }
        });
        for pst in pays {
            bytes += pst.tx.encode().len();
            match ctx.node.submit_tx(pst.tx) {
                Ok(_) => sent += 1,
                Err(e) => {
                    refused.get_or_insert(format!("payment: {e}"));
                    break 'outer;
                }
            }
        }
    }
    drop(wallet);
    let secs = started.elapsed().as_secs_f64();
    let mut out = format!(
        "sent	{sent}
splits	{splits}
bytes	{bytes}
secs	{secs:.2}
"
    );
    if let Some(r) = refused {
        out.push_str(&format!(
            "refused	{r}
"
        ));
    }
    if sent < count && coins.is_empty() {
        out.push_str(
            "note	ran out of mature coins; mine longer and run it again
",
        );
    }
    Ok(out)
}

pub fn set_mining(ctx: &Ctx, on: bool) {
    let mut g = ctx.miner.lock().unwrap();
    match (on, g.is_some()) {
        (true, false) => *g = Some(Miner::start_with(ctx.node.clone(), ctx.lock, ctx.threads.max(usize::from(!ctx.gpu)), ctx.gpu, b"nothings", Arc::new(crate::now))),
        (false, true) => {
            if let Some(m) = g.take() {
                drop(g); // do not hold the lock while the threads wind down
                m.stop();
            }
        }
        _ => {}
    }
}

/// How a transaction looks from this wallet: (kind, amount, other side).
fn classify(ctx: &Ctx, locks: &[Hash256], tx: &Transaction) -> Option<(&'static str, u64, String)> {
    let mine_out: u64 = tx.outputs.iter().filter(|o| locks.contains(&o.lock)).map(|o| o.value).sum();
    if tx.is_coinbase() {
        return (mine_out > 0).then(|| ("mined", mine_out, String::new()));
    }
    if tx.inputs.iter().any(|i| i.claimed_lock().is_some_and(|l| locks.contains(&l))) {
        let others: Vec<_> = tx.outputs.iter().filter(|o| !locks.contains(&o.lock)).collect();
        let to = others.first().map(|o| address::encode(&ctx.net.params, &o.lock)).unwrap_or_default();
        Some(if others.is_empty() { ("self", 0, String::new()) } else { ("sent", others.iter().map(|o| o.value).sum(), to) })
    } else {
        (mine_out > 0).then(|| ("received", mine_out, String::new()))
    }
}

fn clean_memo(tx: &Transaction) -> String {
    nothings_chain::tx::memo_text(&tx.memo).unwrap_or_default()
}

/// Rows `kind, amount, other side, memo, height (0 = pending), time, confirmations, txid`.
fn history(ctx: &Ctx, limit: usize) -> String {
    let locks = my_locks(ctx);
    let mut rows: Vec<String> = ctx.node.with_mempool(|m| {
        m.txids().iter().filter_map(|id| m.get(id)).filter_map(|tx| classify(ctx, &locks, &tx).map(|(k, a, o)| format!("{k}\t{a}\t{o}\t{}\t0\t0\t0\t{}\n", clean_memo(&tx), hex(&tx.txid())))).collect()
    });
    ctx.node.with_chain(|pc| {
        let c = pc.chain();
        let tip = c.height();
        for h in (tip.saturating_sub(HISTORY_BLOCKS)..=tip).rev() {
            let Some(nb) = c.hash_at(h).and_then(|hash| c.nonblock(&hash)) else { continue };
            for tx in &nb.txs {
                if let Some((k, a, o)) = classify(ctx, &locks, tx) {
                    rows.push(format!("{k}\t{a}\t{o}\t{}\t{h}\t{}\t{}\t{}\n", clean_memo(tx), nb.header.time, tip - h + 1, hex(&tx.txid())));
                }
            }
            if rows.len() >= limit {
                break;
            }
        }
    });
    rows.truncate(limit);
    rows.concat()
}

// ----- the command side -----

/// The answer lines of a command, or why there is none.
pub fn call(dir: &Path, net: &Net, fields: &[&str]) -> Result<Vec<String>, String> {
    call_with_password(dir, net, fields, None)
}

/// `call`, with the wallet password sealed for this one request when there is one.
pub fn call_with_password(dir: &Path, net: &Net, fields: &[&str], password: Option<&str>) -> Result<Vec<String>, String> {
    let not_running = || format!("no node is running on {} ({}); start one with `nothings{} node`", dir.display(), net.name, crate::net_flag(net));
    let cookie = std::fs::read_to_string(cookie_path(dir, net)).map_err(|_| not_running())?;
    let mut lines = cookie.lines();
    let port: u16 = lines.next().and_then(|p| p.trim().parse().ok()).ok_or("the control cookie is damaged; restart the node")?;
    let key = lines.next().map(str::trim).ok_or("the control cookie is damaged; restart the node")?;
    if fields.iter().any(|f| f.contains(['\t', '\n', '\r'])) {
        return Err("tabs and line breaks are not allowed in arguments".into());
    }
    let mut s = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), Duration::from_secs(3)).map_err(|_| not_running())?;
    s.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let nonce = random_key();
    let mut command = fields.join("\t");
    if let Some(pw) = password {
        command.push('\t');
        command.push_str(&hide(key, &nonce, pw));
    }
    let req = format!("2:{nonce}:{}\t{command}\n", proof("client", key, &nonce, &command));
    // A busy node answers at once and hangs up, maybe before the request is written: read
    // what it said even if writing failed.
    let wrote = s.write_all(req.as_bytes());
    let mut text = String::new();
    let read = s.take(MAX_ANSWER).read_to_string(&mut text);
    if text.is_empty() {
        wrote.map_err(|e| format!("cannot reach the node (it may be busy with other commands; try again): {e}"))?;
        read.map_err(|e| format!("no answer from the node (it may be busy with other commands; try again): {e}"))?;
    }
    answer(&text, key, &nonce, port)
}

/// The lines of an answer, once it is shown to come from the node that holds the key.
fn answer(text: &str, key: &str, nonce: &str, port: u16) -> Result<Vec<String>, String> {
    let signed = text.trim_end_matches('\n').rsplit_once('\n').and_then(|(body, last)| Some((format!("{body}\n"), last.strip_prefix("proof\t")?)));
    let (body, proven) = match signed {
        Some((body, p)) => {
            let ok = same(p, &proof("node", key, nonce, &body));
            (body, ok)
        }
        None => (text.to_string(), false),
    };
    let mut lines = body.lines().map(str::to_string);
    match lines.next().as_deref() {
        Some("ok") if proven => Ok(lines.collect()),
        Some("ok") => Err(format!("the program on port {port} is not the node of this data folder (its answer does not carry the key); if the node stopped without cleaning up, start it again")),
        Some("error") => Err(lines.next().unwrap_or_default()),
        _ => Err("the node closed the connection without an answer (it may be busy with other commands); try again".into()),
    }
}

/// `name TAB value` lines as a lookup.
pub fn field<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines.iter().find_map(|l| l.split_once('\t').filter(|(k, _)| *k == name).map(|(_, v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_comparison() {
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
    }

    #[test]
    fn a_password_crosses_sealed_and_only_for_its_own_request() {
        let (key, nonce) = (random_key(), random_key());
        let field = hide(&key, &nonce, "my wallet password");
        assert!(field.starts_with("pw:") && !field.contains("password"));
        assert_eq!(unhide(&key, &nonce, &field).as_deref().map(String::as_str), Some("my wallet password"));
        assert!(unhide(&key, &random_key(), &field).is_none(), "another request's nonce");
        assert!(unhide(&random_key(), &nonce, &field).is_none(), "another key");
        assert!(unhide(&key, &nonce, "pw:zz").is_none());
        assert!(unhide(&key, &nonce, &field[..field.len() - 2]).is_none(), "cut short");
    }

    #[test]
    fn an_answer_counts_only_with_the_proof_of_the_key() {
        let (key, nonce) = (random_key(), random_key());
        let body = "ok\nheight\t12\n";
        let real = format!("{body}proof\t{}\n", proof("node", &key, &nonce, body));
        assert_eq!(answer(&real, &key, &nonce, 1).unwrap(), vec!["height\t12".to_string()]);
        // Another key (a stranger on the port), another nonce (a replayed answer), a changed
        // body, a proof made as the client, or none at all: not believed.
        let other = random_key();
        assert!(answer(&format!("{body}proof\t{}\n", proof("node", &other, &nonce, body)), &key, &nonce, 1).is_err());
        assert!(answer(&format!("{body}proof\t{}\n", proof("node", &key, &other, body)), &key, &nonce, 1).is_err());
        assert!(answer(&real.replace("12", "13"), &key, &nonce, 1).is_err());
        assert!(answer(&format!("{body}proof\t{}\n", proof("client", &key, &nonce, body)), &key, &nonce, 1).is_err());
        assert!(answer(body, &key, &nonce, 1).is_err());
        // An error is shown as it is: it cannot make anyone think something was done.
        assert_eq!(answer("error\nthe node is busy\n", &key, &nonce, 1).unwrap_err(), "the node is busy");
        // The proofs of the two sides differ, and fields cannot be shifted between parts.
        assert_ne!(proof("client", &key, &nonce, "status"), proof("node", &key, &nonce, "status"));
        assert_ne!(proof("node", "ab", "c", "d"), proof("node", "a", "bc", "d"));
    }

    #[test]
    fn fields_are_found_by_name() {
        let lines = vec!["height\t12".to_string(), "tip\tab".to_string()];
        assert_eq!(field(&lines, "height"), Some("12"));
        assert_eq!(field(&lines, "peers"), None);
    }
}
