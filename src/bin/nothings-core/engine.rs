//! Everything Nothings Core does apart from drawing: the data directory, the wallet files, the
//! embedded node, a once-a-second snapshot of its state for the window, and mining control.
//!
//! The node and the miner are the same library code the `nothings` command line uses; this file
//! only wires them to a window. The recovery phrase is read from its file only to sign a payment
//! (or once, to derive the public key a shared address needs) and is wiped from memory
//! afterwards; the node and the miner see only the public address.

use crate::contracts::{self, Contract, ContractRow};
use nothings_chain::address;
use nothings_chain::address::AddressError;
use nothings_chain::attachment::Attachment;
use nothings_chain::chain::UtxoEntry;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{FeeSpeed, Mempool, MempoolConfig, MempoolError};
use nothings_chain::miner::Miner;
use nothings_chain::net::node::{Node, NodeConfig};
use nothings_chain::network::Network;
use nothings_chain::params::{COIN, Params};
use nothings_chain::pow::nonblock_work;
use nothings_chain::pst::PstError;
use nothings_chain::storage::PersistentChain;
use nothings_chain::tx::TxError;
use nothings_chain::tx::{OutPoint, Transaction};
use nothings_chain::vault;
use nothings_chain::wallet::{self, Balance, MAX_ADDRESSES, Wallet, WalletError, balance_of};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ───────────── network, directories, wallet files ─────────────

pub struct Net {
    pub name: &'static str,
    pub params: Params,
}

pub fn network(kind: Network) -> Net {
    Net { name: kind.name(), params: kind.params() }
}

/// `%APPDATA%\Nothings` on Windows, `~/Library/Application Support/Nothings` on macOS,
/// `~/.nothings` elsewhere (the same place the `nothings` command line uses on Mac and Linux).
pub fn default_dir() -> PathBuf {
    if cfg!(windows)
        && let Some(a) = std::env::var_os("APPDATA")
    {
        return PathBuf::from(a).join("Nothings");
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") { home.join("Library/Application Support/Nothings") } else { home.join(".nothings") }
}

/// The file next to the default folder that remembers another data folder the owner chose.
fn location_file() -> PathBuf {
    default_dir().join("data-folder.txt")
}

/// The data folder chosen at the first start, if it is not the default one.
pub fn chosen_dir() -> Option<PathBuf> {
    let text = std::fs::read_to_string(location_file()).ok()?;
    let path = PathBuf::from(text.trim());
    (!text.trim().is_empty() && path.is_absolute()).then_some(path)
}

/// Remember `dir` as the data folder for the next starts (the default needs no note).
pub fn remember_dir(dir: &Path) -> Result<(), String> {
    if dir == default_dir() {
        let _ = std::fs::remove_file(location_file());
        return Ok(());
    }
    private_dir(&default_dir()).map_err(|e| format!("cannot create {}: {e}", default_dir().display()))?;
    std::fs::write(location_file(), format!("{}\n", dir.display())).map_err(|e| format!("cannot write {}: {e}", location_file().display()))
}

/// Make sure the program can keep its data in `dir`: create it and write a test file there.
pub fn check_dir(dir: &Path) -> Result<(), String> {
    private_dir(dir).map_err(|e| e.to_string())?;
    let probe = dir.join(".nothings-write-test");
    std::fs::write(&probe, b"ok").map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(probe);
    Ok(())
}

/// Bytes free for this user on the disk that holds `dir` (or would hold it once created).
pub fn free_space(dir: &Path) -> Option<u64> {
    let existing = dir.ancestors().find(|a| a.exists())?;
    fs4::available_space(existing).ok()
}

/// Where to keep the data when the owner picked `picked` in a folder dialog: the folder itself
/// if it is empty or already holds Nothings data, otherwise a `Nothings` folder inside it (so
/// picking `D:\` does not spread files over the root of the disk).
pub fn data_dir_in(picked: &Path) -> PathBuf {
    let empty = std::fs::read_dir(picked).map(|mut d| d.next().is_none()).unwrap_or(true);
    let ours = phrase_path(picked).exists() || picked.join("nothings-core.conf").exists() || picked.file_name().is_some_and(|n| n.eq_ignore_ascii_case("nothings"));
    if empty || ours { picked.to_path_buf() } else { picked.join("Nothings") }
}

fn phrase_path(dir: &Path) -> PathBuf {
    dir.join("wallet.phrase")
}
fn address_path(dir: &Path, net: &str) -> PathBuf {
    dir.join(format!("address.{net}.txt"))
}

pub fn has_wallet(dir: &Path) -> bool {
    phrase_path(dir).exists() && address_path(dir, "mainnet").exists()
}

/// A new file only this account can open, on disk before it returns.
pub(crate) fn private_file(path: &Path, content: &str) -> std::io::Result<()> {
    nothings_chain::private::write_new(path, content.as_bytes())
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    nothings_chain::private::create_dir(path)
}

/// Store a wallet: the phrase file (never overwritten, sealed with `password` if there is
/// one) and the public addresses.
pub fn write_wallet(dir: &Path, w: &Wallet, password: Option<&str>) -> Result<(), String> {
    if phrase_path(dir).exists() {
        return Err("a wallet already exists here; refusing to overwrite it".into());
    }
    private_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // A folder that existed already (picked by the user, or left by an older version) is
    // closed to other accounts before the phrase goes in.
    let _ = nothings_chain::private::restrict(dir);
    let phrase = w.phrase();
    let text = file_text(&phrase, password)?;
    private_file(&phrase_path(dir), &text).map_err(|e| format!("cannot write the phrase file: {e}"))?;
    if password.is_some() {
        keep_unlocked(dir, phrase);
    }
    write_addresses(dir, w)
}

/// What goes in the phrase file: the words, sealed with `password` when there is one.
fn file_text(phrase: &str, password: Option<&str>) -> Result<Zeroizing<String>, String> {
    Ok(Zeroizing::new(match password {
        Some(pw) => vault::seal(phrase, pw).map_err(|e| e.to_string())?,
        None => format!("{phrase}\n"),
    }))
}

// ───────────── the wallet password ─────────────

/// The words of each unlocked wallet whose file has a password, by folder. They stay in memory
/// only until that wallet is locked again (by hand, after the idle time, or on exit).
static UNLOCKED: Mutex<Vec<(PathBuf, Zeroizing<String>)>> = Mutex::new(Vec::new());

fn keep_unlocked(dir: &Path, phrase: Zeroizing<String>) {
    let mut list = UNLOCKED.lock().unwrap();
    list.retain(|(d, _)| d != dir);
    list.push((dir.to_path_buf(), phrase));
}

fn unlocked_phrase(dir: &Path) -> Option<Zeroizing<String>> {
    UNLOCKED.lock().unwrap().iter().find(|(d, _)| d == dir).map(|(_, p)| p.clone())
}

/// Whether the wallet file in `dir` is locked with a password.
pub fn wallet_sealed(dir: &Path) -> bool {
    std::fs::read_to_string(phrase_path(dir)).is_ok_and(|t| vault::is_sealed(&t))
}

/// Whether the wallet can sign: its file has no password, or it was unlocked.
pub fn is_unlocked(dir: &Path) -> bool {
    !wallet_sealed(dir) || unlocked_phrase(dir).is_some()
}

/// The words in the file, opened with `password`.
fn open_file(dir: &Path, password: &str) -> Result<Zeroizing<String>, PasswordError> {
    let text = Zeroizing::new(std::fs::read_to_string(phrase_path(dir)).map_err(|e| PasswordError::Io(e.to_string()))?);
    if !vault::is_sealed(&text) {
        return Ok(Zeroizing::new(text.trim().to_string()));
    }
    vault::open(&text, password).map_err(|e| match e {
        vault::VaultError::WrongPassword | vault::VaultError::EmptyPassword => PasswordError::Wrong,
        vault::VaultError::Damaged => PasswordError::Damaged,
    })
}

/// Unlock the wallet for signing until `lock_wallet`.
pub fn unlock(dir: &Path, password: &str) -> Result<(), PasswordError> {
    let phrase = open_file(dir, password)?;
    Wallet::from_phrase(&phrase).map_err(|_| PasswordError::Damaged)?;
    keep_unlocked(dir, phrase);
    Ok(())
}

/// Forget the unlocked words of the wallet in `dir`.
pub fn lock_wallet(dir: &Path) {
    UNLOCKED.lock().unwrap().retain(|(d, _)| d != dir);
}

/// Whether `password` opens the wallet file (always true for a file without one).
pub fn check_password(dir: &Path, password: &str) -> bool {
    !wallet_sealed(dir) || open_file(dir, password).is_ok()
}

/// Set, change (`new` is Some) or remove (`new` is None) the password. `current` must open the
/// file when it has one. The file is replaced in one step.
pub fn set_password(dir: &Path, current: &str, new: Option<&str>) -> Result<(), PasswordError> {
    if let Some(pw) = new
        && pw.chars().count() < vault::MIN_PASSWORD_CHARS
    {
        return Err(PasswordError::TooShort);
    }
    let phrase = open_file(dir, current)?;
    let w = Wallet::from_phrase(&phrase).map_err(|_| PasswordError::Damaged)?;
    let text = file_text(&w.phrase(), new).map_err(PasswordError::Io)?;
    nothings_chain::private::replace(&phrase_path(dir), text.as_bytes()).map_err(|e| PasswordError::Io(e.to_string()))?;
    match new {
        Some(_) => keep_unlocked(dir, phrase),
        None => lock_wallet(dir),
    }
    Ok(())
}

/// The 24 words, for the owner to see again. Needs the password when the file has one.
pub fn show_phrase(dir: &Path, password: &str) -> Result<Zeroizing<String>, PasswordError> {
    let phrase = open_file(dir, password)?;
    Wallet::from_phrase(&phrase).map_err(|_| PasswordError::Damaged)?;
    Ok(phrase)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordError {
    Wrong,
    TooShort,
    Damaged,
    Io(String),
}

impl PasswordError {
    pub fn text(&self, lang: Lang) -> String {
        let ru = lang == Lang::Ru;
        match self {
            PasswordError::Wrong => {
                (if ru { "Пароль не подходит. Проверьте раскладку и Caps Lock." } else { "That password is wrong. Check the keyboard layout and Caps Lock." }).into()
            }
            PasswordError::TooShort => {
                if ru {
                    format!("Пароль слишком короткий: нужно хотя бы {} символов.", vault::MIN_PASSWORD_CHARS)
                } else {
                    format!("The password is too short: use at least {} characters.", vault::MIN_PASSWORD_CHARS)
                }
            }
            PasswordError::Damaged => (if ru {
                "Файл кошелька повреждён или создан более новой версией. Восстановите кошелёк по 24 словам."
            } else {
                "The wallet file is damaged or was made by a newer version. Restore the wallet from its 24 words."
            })
            .into(),
            PasswordError::Io(e) => {
                if ru {
                    format!("Не удалось прочитать или записать файл кошелька: {e}")
                } else {
                    format!("Cannot read or write the wallet file: {e}")
                }
            }
        }
    }
}

/// The primary address on every network, next to the phrase (public data).
fn write_addresses(dir: &Path, w: &Wallet) -> Result<(), String> {
    for kind in Network::ALL {
        let n = network(kind);
        let path = address_path(dir, n.name);
        nothings_chain::private::replace(&path, format!("{}\n", w.address(&n.params)).as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// The wallet, if it can sign: its file has no password, or it is unlocked.
pub fn load_wallet(dir: &Path) -> Result<Wallet, String> {
    wallet_for(dir).map_err(|e| e.text(Lang::En))
}

/// `load_wallet` with the reason as a `CoreError`.
pub(crate) fn wallet_for(dir: &Path) -> Result<Wallet, CoreError> {
    let text = Zeroizing::new(std::fs::read_to_string(phrase_path(dir)).map_err(|e| CoreError::Io(format!("no wallet phrase file: {e}")))?);
    let phrase = if vault::is_sealed(&text) { unlocked_phrase(dir).ok_or(CoreError::Locked)? } else { text };
    Ok(Wallet::from_phrase(&phrase).map_err(CoreError::Wallet)?.with_addresses(address_count(dir)))
}

/// All addresses in use, one per line, primary first: the same file `nothings wallet
/// new-address` writes. Public data: the node watches them without the phrase.
fn address_list_path(dir: &Path, net: &str) -> PathBuf {
    dir.join(format!("addresses.{net}.txt"))
}

fn address_count(dir: &Path) -> u32 {
    std::fs::read_to_string(address_list_path(dir, "mainnet")).map_or(1, |s| s.lines().filter(|l| !l.trim().is_empty()).count() as u32).max(1)
}

/// The locks of every address in use on `net`, primary first; just `primary` without a list.
fn read_locks(dir: &Path, net: &Net, primary: Hash256) -> Vec<Hash256> {
    let mut locks = vec![primary];
    if let Ok(list) = std::fs::read_to_string(address_list_path(dir, net.name)) {
        for l in list.lines().filter_map(|l| address::decode(&net.params, l.trim()).ok()) {
            if !locks.contains(&l) {
                locks.push(l);
            }
        }
    }
    locks
}

/// Record that addresses `0..count` are in use, on both networks.
fn write_address_list(dir: &Path, w: &Wallet, count: u32) -> Result<(), String> {
    let locks: Vec<Hash256> = (0..count).map(|i| w.lock_at(i)).collect();
    for kind in Network::ALL {
        let n = network(kind);
        let path = address_list_path(dir, n.name);
        let text: String = locks.iter().map(|l| format!("{}\n", address::encode(&n.params, l))).collect();
        nothings_chain::private::replace(&path, text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

// ───────────── settings (nothings-core.conf, one `key=value` per line) ─────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Cpu,
    Gpu,
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    En,
    Ru,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Theme {
    /// Follow the operating system.
    System,
    Dark,
    Light,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub theme: Theme,
    pub mode: Mode,
    pub threads: usize,
    pub mine_on_start: bool,
    /// Accept peers that dial us (as Bitcoin Core does by default).
    pub incoming: bool,
    /// Where to listen; empty = every interface on the network's usual port.
    pub listen: String,
    pub connect: Vec<String>,
    pub lang: Lang,
    /// Interface scale, 1.0 = 100 %.
    pub zoom: f32,
    /// Show the "Getting started" card on the Node tab.
    pub show_intro: bool,
    /// Lock a wallet that has a password after this many idle minutes; 0 = never.
    pub lock_minutes: u32,
    /// Look for new releases on GitHub: None until the owner has answered.
    pub check_updates: Option<bool>,
    /// A release the owner chose to skip.
    pub skip_version: String,
}

/// Idle times offered for locking the wallet, in minutes (0 = never).
pub const LOCK_MINUTES: [u32; 5] = [0, 5, 15, 30, 60];

/// Interface scales offered in the settings.
pub const ZOOMS: [f32; 5] = [0.9, 1.0, 1.1, 1.25, 1.5];

impl Config {
    pub fn default_threads() -> usize {
        std::thread::available_parallelism().map_or(2, |n| n.get()).saturating_sub(2).max(1)
    }

    pub fn load(dir: &Path) -> Config {
        let mut c = Config {
            show_intro: true,
            zoom: 1.0,
            theme: Theme::System,
            mode: Mode::Cpu,
            threads: Self::default_threads(),
            mine_on_start: false,
            incoming: true,
            listen: String::new(),
            connect: Vec::new(),
            lang: Lang::En,
            lock_minutes: 15,
            check_updates: None,
            skip_version: String::new(),
        };
        let Ok(text) = std::fs::read_to_string(dir.join("nothings-core.conf")) else { return c };
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "mode" => {
                    c.mode = match v {
                        "gpu" => Mode::Gpu,
                        "both" => Mode::Both,
                        _ => Mode::Cpu,
                    }
                }
                "threads" => c.threads = v.parse().unwrap_or(c.threads).max(1),
                "mine_on_start" => c.mine_on_start = v == "1",
                "listen" => c.listen = v.to_string(),
                "incoming" => c.incoming = v != "0",
                "connect" if !v.is_empty() => c.connect.push(v.to_string()),
                "lang" => c.lang = if v == "ru" { Lang::Ru } else { Lang::En },
                "theme" => {
                    c.theme = match v {
                        "light" => Theme::Light,
                        "dark" => Theme::Dark,
                        _ => Theme::System,
                    }
                }
                "intro" => c.show_intro = v != "0",
                "zoom" => c.zoom = v.parse().ok().filter(|z| ZOOMS.contains(z)).unwrap_or(1.0),
                "lock_minutes" => c.lock_minutes = v.parse().ok().filter(|m| LOCK_MINUTES.contains(m)).unwrap_or(15),
                "updates" => c.check_updates = Some(v == "1"),
                "skip_version" => c.skip_version = v.chars().filter(|ch| ch.is_ascii_alphanumeric() || ".-+".contains(*ch)).take(40).collect(),
                _ => {}
            }
        }
        c
    }

    pub fn save(&self, dir: &Path) {
        let mut s = String::new();
        s += &format!(
            "mode={}\n",
            match self.mode {
                Mode::Cpu => "cpu",
                Mode::Gpu => "gpu",
                Mode::Both => "both",
            }
        );
        s += &format!("threads={}\nmine_on_start={}\n", self.threads, u8::from(self.mine_on_start));
        s += &format!(
            "listen={}\nlang={}\ntheme={}\n",
            self.listen,
            if self.lang == Lang::Ru { "ru" } else { "en" },
            match self.theme {
                Theme::Light => "light",
                Theme::Dark => "dark",
                Theme::System => "system",
            }
        );
        s += &format!("zoom={}\nintro={}\nincoming={}\n", self.zoom, u8::from(self.show_intro), u8::from(self.incoming));
        s += &format!("lock_minutes={}\n", self.lock_minutes);
        if let Some(u) = self.check_updates {
            s += &format!("updates={}\n", u8::from(u));
        }
        if !self.skip_version.is_empty() {
            s += &format!("skip_version={}\n", self.skip_version);
        }
        for c in &self.connect {
            s += &format!("connect={c}\n");
        }
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(dir.join("nothings-core.conf"), s);
    }
}

// ───────────── what the window shows ─────────────

#[derive(Clone)]
pub struct BlockRow {
    pub height: u64,
    pub hash: String,
    pub time: u64,
    pub txs: usize,
    pub mine: bool,
    /// What the coinbase paid.
    pub reward: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// A nonblock this miner found.
    Found,
    /// A nonblock from the network.
    Block,
    Peer,
    Warn,
    Info,
}

/// One line of the node's own journal, shown in the console.
#[derive(Clone)]
pub struct LogLine {
    pub time: u64,
    pub kind: LogKind,
    pub text: String,
    /// The same line in Russian.
    pub ru: String,
}

/// One unspent output of this wallet.
pub struct UtxoRow {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    /// Which of the wallet's addresses holds it (0 = primary).
    pub address: usize,
    pub height: u64,
    pub confirmations: u64,
    pub coinbase: bool,
    /// A mined output that cannot be spent yet.
    pub maturing: bool,
    /// A waiting transaction already spends it.
    pub reserved: bool,
}

/// One address of this wallet and what it holds.
pub struct AddrRow {
    pub address: String,
    pub spendable: u64,
    pub immature: u64,
    pub coins: usize,
}

pub struct ActRow {
    pub kind: &'static str, // mined | received | sent | self
    pub amount: u64,
    pub counterparty: String,
    pub memo: String,
    /// A file sent with the payment.
    pub attachment: Option<Arc<Attachment>>,
    pub height: Option<u64>,
    pub time: Option<u64>,
    pub confirmations: u64,
    pub txid: String,
}

#[derive(Default)]
pub struct Snapshot {
    pub height: u64,
    pub peers: Vec<(SocketAddr, u64, bool)>,
    pub best_peer_height: u64,
    pub mempool: usize,
    pub spendable: u64,
    pub immature: u64,
    /// Fee rates for slow, normal and fast payments (units per 1000 bytes).
    pub fee_rates: [u64; 3],
    /// Addresses banned now: (ip, until, why).
    pub bans: Vec<(std::net::IpAddr, u64, &'static str)>,
    pub blocks: Vec<BlockRow>,
    pub activity: Vec<ActRow>,
    pub utxos: Vec<UtxoRow>,
    pub addresses: Vec<AddrRow>,
    pub mining: bool,
    pub mining_busy: bool,
    pub hashrate: f64,
    pub found: u64,
    pub stale: u64,
    pub eta_secs: Option<f64>,
    pub history: VecDeque<f32>,
    /// Waiting transactions, one sample a second.
    pub mempool_history: VecDeque<f32>,
    /// Seconds between the newest nonblocks, oldest first.
    pub gaps: Vec<f32>,
    /// Network difficulty of the next nonblock (1 = the easiest mainnet target).
    pub difficulty: f64,
    /// Newest last.
    pub log: Vec<LogLine>,
    pub fatal: Option<String>,
    pub contracts: Vec<ContractRow>,
    /// Of the last 100 nonblocks, how many vote for a rule change this version does not know.
    pub unknown_votes: u64,
}

const LOG_LINES: usize = 500;

/// Points kept in the hashrate chart (one per second); the window draws that many.
pub const HISTORY: usize = 120;
const ACTIVITY_BLOCKS: u64 = 150;

/// The first 8 bytes of a nonblock hash, most significant first, as the explorer and the
/// `nothings` command show it.
fn hex8(b: &[u8]) -> String {
    b.iter().rev().take(8).map(|x| format!("{x:02x}")).collect()
}

fn work_f64(bits: u32) -> f64 {
    nonblock_work(bits).to_u64_digits().iter().rev().fold(0.0, |a, d| a * 18_446_744_073_709_551_616.0 + *d as f64)
}

/// Units -> "12.5" (up to 8 decimals, no trailing zeros).
pub fn coins(units: u64) -> String {
    let (w, f) = (units / COIN, units % COIN);
    if f == 0 { w.to_string() } else { format!("{w}.{f:08}").trim_end_matches('0').to_string() }
}

/// "1.5" -> 150_000_000 units; at most 8 decimals, no signs, no exponents.
pub fn parse_amount(s: &str) -> Option<u64> {
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > 8 || !whole.bytes().chain(frac.bytes()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let w: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let f: u64 = format!("{frac:0<8}").parse().ok()?;
    // More than all coins that can ever exist is a typo, not an amount.
    w.checked_mul(COIN)?.checked_add(f).filter(|v| *v <= nothings_chain::params::MAX_MONEY)
}

pub fn rate_text(h: f64) -> String {
    const U: [&str; 5] = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s"];
    let (mut v, mut i) = (h, 0);
    while v >= 1000.0 && i < U.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    format!("{v:.2} {}", U[i])
}

/// Unix seconds -> "2026-12-02 00:56" (UTC).
pub fn time_text(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

// ───────────── the running node ─────────────

pub struct Core {
    /// Where peers can dial us, if we accept them.
    pub listen: Option<SocketAddr>,
    /// Why accepting peers was asked for but is not possible (the port is taken, say).
    pub listen_error: Option<String>,
    pub node: Arc<Node>,
    pub net: Arc<Net>,
    pub lock: Hash256,
    /// Every address in use, primary first; grows when the owner makes a new one.
    locks: Arc<Mutex<Vec<Hash256>>>,
    pub dir: PathBuf,
    pub snap: Arc<Mutex<Snapshot>>,
    miner: Arc<Mutex<Option<Miner>>>,
    busy: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    refresher: Option<JoinHandle<()>>,
    /// Unix time the node was started, for the uptime.
    pub started: u64,
    /// Public key of address #0, derived the first time a contract needs it.
    pub(crate) my_key: Arc<Mutex<Option<Vec<u8>>>>,
    pub(crate) contracts: Arc<Mutex<Vec<Contract>>>,
    /// Bumped when the contract list changes, so the snapshot is redone at once.
    contracts_rev: Arc<AtomicU64>,
}

/// A payment ready for review.
/// Rename the chain folder of a network to `<network>.old-<unix time>` so the node can start a
/// new one. Nothing is deleted; the wallet files sit outside this folder and stay.
pub fn set_aside_chain(dir: &Path, kind: Network) -> Result<(), String> {
    let name = kind.name();
    let (from, to) = (dir.join(name), dir.join(format!("{name}.old-{}", now())));
    std::fs::rename(&from, &to).map_err(|e| format!("cannot rename {} to {}: {e}", from.display(), to.display()))
}

/// A payment laid out and priced, not yet signed (signing takes a good part of a second).
pub struct Quote {
    pub pst: nothings_chain::pst::Pst,
    pub fee: u64,
    /// What the payee gets (with "send all", what is left after the fee).
    pub amount: u64,
    /// The fee rate it was priced at, units per 1000 bytes.
    pub rate: u64,
}

/// What the owner asked to pay.
pub struct SendRequest<'a> {
    pub to: &'a str,
    /// Ignored when `all` is set.
    pub amount: &'a str,
    /// Text, or a file packed by `attachment`.
    pub memo: &'a [u8],
    pub speed: FeeSpeed,
    /// Every spendable coin, the fee taken from the amount.
    pub all: bool,
}

/// The port nodes listen on by default.
pub fn default_port(kind: Network) -> u16 {
    kind.default_port()
}

impl Core {
    pub fn start(dir: &Path, kind: Network, cfg: &Config, repaint: impl Fn() + Send + 'static) -> Result<Core, String> {
        let net = Arc::new(network(kind));
        let regtest = kind == Network::Regtest;
        // A wallet made before this network existed has no address file for it yet.
        if !address_path(dir, net.name).exists()
            && let Ok(w) = load_wallet(dir)
        {
            write_addresses(dir, &w)?;
            write_address_list(dir, &w, address_count(dir))?;
        }
        let address = std::fs::read_to_string(address_path(dir, net.name)).map_err(|_| "no wallet address file".to_string())?.trim().to_string();
        let lock = address::decode(&net.params, &address).map_err(|e| format!("bad address file: {e}"))?;
        // Every start: a folder made by an older version, or picked on a disk whose
        // permissions let other accounts in, is closed to them (Windows; see `private`).
        let closed = nothings_chain::private::restrict(dir).err().map(|e| e.to_string());
        let data = dir.join(net.name);
        private_dir(&data).map_err(|e| format!("cannot create {}: {e}", data.display()))?;
        let genesis = kind.genesis();
        let chain = PersistentChain::open(net.params.clone(), &data, &genesis, now()).map_err(|e| format!("cannot open the chain database in {}: {e}", data.display()))?;
        let pool = Mempool::new(MempoolConfig::for_params(&net.params));
        let (listen, listen_error) = if cfg.incoming {
            let addr = match cfg.listen.trim() {
                "" => SocketAddr::from(([0, 0, 0, 0], default_port(kind))),
                s => s.parse::<SocketAddr>().map_err(|_| format!("listen address '{s}' must look like 0.0.0.0:9000"))?,
            };
            // Another program (a second node, say) may hold the port: then run without
            // accepting peers rather than not at all, and say why.
            match std::net::TcpListener::bind(addr) {
                Ok(probe) => {
                    drop(probe);
                    (Some(addr), None)
                }
                Err(e) => (None, Some(format!("{addr}: {e}"))),
            }
        } else {
            (None, None)
        };
        let connect: Vec<SocketAddr> = cfg.connect.iter().filter_map(|s| s.trim().parse().ok()).collect();
        let mut node_cfg = NodeConfig { listen, connect, peers_file: Some(data.join("peers.dat")), ..NodeConfig::default() };
        if regtest {
            node_cfg = node_cfg.for_test_network();
        }
        // The built-in seeds help a new node find the network; saved peers replace them.
        if node_cfg.connect.is_empty() {
            node_cfg.dns_seeds = kind.seeds();
        }
        let node = Arc::new(Node::start(node_cfg, chain, pool).map_err(|e| format!("cannot start the node: {e}"))?);

        let locks = Arc::new(Mutex::new(read_locks(dir, &net, lock)));
        let contracts = Arc::new(Mutex::new(contracts::load(dir, net.name)));
        let (my_key, contracts_rev) = (Arc::new(Mutex::new(None)), Arc::new(AtomicU64::new(0)));
        let snap = Arc::new(Mutex::new(Snapshot::default()));
        let miner: Arc<Mutex<Option<Miner>>> = Arc::new(Mutex::new(None));
        let busy = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let refresher = {
            let watch = Watch {
                node: node.clone(),
                net: net.clone(),
                locks: locks.clone(),
                contracts: contracts.clone(),
                contracts_rev: contracts_rev.clone(),
                my_key: my_key.clone(),
                dir: dir.to_path_buf(),
            };
            let (snap, miner, busy, stop) = (snap.clone(), miner.clone(), busy.clone(), stop.clone());
            thread::spawn(move || refresh_loop(watch, snap, miner, busy, stop, closed, repaint))
        };
        Ok(Core { listen, listen_error, node, net, lock, locks, dir: dir.to_path_buf(), snap, miner, busy, stop, refresher: Some(refresher), started: now(), my_key, contracts, contracts_rev })
    }

    pub fn is_mining(&self) -> bool {
        self.miner.lock().unwrap().is_some()
    }

    /// Start mining in the background (the GPU takes a second or two to initialise).
    pub fn start_mining(&self, mode: Mode, threads: usize) {
        if self.busy.swap(true, Ordering::SeqCst) || self.is_mining() {
            self.busy.store(false, Ordering::SeqCst);
            return;
        }
        let (node, lock, miner, busy) = (self.node.clone(), self.lock, self.miner.clone(), self.busy.clone());
        thread::spawn(move || {
            let (cpu, gpu) = match mode {
                Mode::Cpu => (threads.max(1), false),
                Mode::Gpu => (0, true),
                Mode::Both => (threads.max(1), true),
            };
            let m = Miner::start_with(node, lock, cpu, gpu, b"nothings", Arc::new(now));
            *miner.lock().unwrap() = Some(m);
            busy.store(false, Ordering::SeqCst);
        });
    }

    pub fn stop_mining(&self) {
        if self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let taken = self.miner.lock().unwrap().take();
        let busy = self.busy.clone();
        thread::spawn(move || {
            if let Some(m) = taken {
                m.stop();
            }
            busy.store(false, Ordering::SeqCst);
        });
    }

    pub(crate) fn locks(&self) -> Vec<Hash256> {
        self.locks.lock().unwrap().clone()
    }

    pub(crate) fn contracts_changed(&self) {
        self.contracts_rev.fetch_add(1, Ordering::SeqCst);
    }

    /// Every address in use on this network, primary first.
    pub fn addresses(&self) -> Vec<String> {
        self.locks.lock().unwrap().iter().map(|l| address::encode(&self.net.params, l)).collect()
    }

    /// Hand out the next address of the wallet and start watching it.
    pub fn new_address(&self) -> Result<String, CoreError> {
        let wallet = wallet_for(&self.dir)?;
        let count = address_count(&self.dir);
        if count >= MAX_ADDRESSES {
            return Err(CoreError::TooManyAddresses);
        }
        write_address_list(&self.dir, &wallet, count + 1).map_err(CoreError::Io)?;
        *self.locks.lock().unwrap() = read_locks(&self.dir, &self.net, self.lock);
        Ok(wallet.address_at(&self.net.params, count))
    }

    /// Look for coins on the first `range` addresses of the wallet (after a restore, addresses
    /// made earlier are not known yet) and keep every one up to the highest that holds any.
    /// Returns the outputs found and the addresses now in use.
    pub fn rescan(&self, range: u32) -> Result<(usize, u32), CoreError> {
        let wallet = wallet_for(&self.dir)?;
        let locks: Vec<Hash256> = (0..range.clamp(1, MAX_ADDRESSES)).map(|i| wallet.lock_at(i)).collect();
        let found = self.node.with_chain(|pc| pc.chain().utxos_for(&locks)).map_err(|e| CoreError::Io(e.to_string()))?;
        let highest = found.iter().filter_map(|(_, e)| locks.iter().position(|l| *l == e.out.lock)).max().unwrap_or(0) as u32;
        let count = (highest + 1).max(address_count(&self.dir));
        write_address_list(&self.dir, &wallet, count).map_err(CoreError::Io)?;
        *self.locks.lock().unwrap() = read_locks(&self.dir, &self.net, self.lock);
        Ok((found.len(), count))
    }

    /// Lay out and price a payment at the network's current fee rate (nothing is signed or
    /// sent yet; `send_quote` does both).
    pub fn prepare_send(&self, r: &SendRequest) -> Result<Quote, CoreError> {
        let to = address::decode(&self.net.params, r.to.trim()).map_err(CoreError::Address)?;
        let cfg = MempoolConfig::for_params(&self.net.params);
        if r.memo.len() > cfg.max_memo_bytes {
            return Err(CoreError::Wallet(WalletError::MemoTooLong));
        }
        let wallet = wallet_for(&self.dir)?; // the keys are in memory only inside this function
        let locks = self.locks.lock().unwrap().clone();
        let (utxos, height) = (my_utxos(&self.node, &locks), self.node.with_chain(|pc| pc.chain().height()));
        let rate = self.node.with_mempool(|m| m.fee_rate_for(r.speed));
        let reserved = reserved(&self.node, &utxos);
        let pst = if r.all {
            wallet.plan_send_all(&self.net.params, &utxos, &reserved, height + 1, to, rate, cfg.dust_limit, r.memo).map_err(CoreError::Wallet)?
        } else {
            let amount = parse_amount(r.amount).ok_or(CoreError::Amount)?;
            wallet.plan_send(&self.net.params, &utxos, &reserved, height + 1, to, amount, rate, cfg.dust_limit, r.memo).map_err(CoreError::Wallet)?
        };
        let amount = pst.tx.outputs.iter().filter(|o| o.lock == to).map(|o| o.value).sum();
        Ok(Quote { fee: pst.fee(), amount, rate, pst })
    }

    /// Let a banned address connect again.
    pub fn unban(&self, ip: std::net::IpAddr) {
        self.node.unban(ip);
    }

    /// Sign a reviewed payment (every input on its own core) and send it.
    pub fn send_quote(&self, mut q: Quote) -> Result<String, CoreError> {
        let wallet = wallet_for(&self.dir)?;
        wallet.sign_pst(&mut q.pst, &self.net.params);
        self.submit(q.pst.tx)
    }

    pub fn submit(&self, tx: Transaction) -> Result<String, CoreError> {
        let acc = self.node.submit_tx(tx).map_err(CoreError::Refused)?;
        Ok(acc.txid.iter().map(|x| format!("{x:02x}")).collect())
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.refresher.take() {
            let _ = h.join();
        }
        if let Some(m) = self.miner.lock().unwrap().take() {
            m.stop();
        }
        self.node.shutdown();
    }
}

pub(crate) fn my_utxos(node: &Node, locks: &[Hash256]) -> Vec<(OutPoint, UtxoEntry)> {
    node.with_chain(|pc| pc.chain().utxos_for(locks).unwrap_or_default())
}

/// Why a wallet action failed, in words for the owner in either language.
#[derive(Debug)]
pub enum CoreError {
    Address(AddressError),
    Amount,
    Wallet(WalletError),
    Refused(MempoolError),
    TooManyAddresses,
    /// Something about a contract, in both languages.
    Contract(&'static str, &'static str),
    Pst(PstError),
    Io(String),
    /// The wallet file has a password and the wallet is locked.
    Locked,
}

impl CoreError {
    pub fn text(&self, lang: Lang) -> String {
        let ru = lang == Lang::Ru;
        let pick = |en: &str, r: &str| if ru { r.to_string() } else { en.to_string() };
        match self {
            CoreError::Address(AddressError::Invalid) => {
                pick("Address: not a valid address (bad characters, length or checksum).", "Адрес: неверный адрес (лишние символы, не та длина или контрольная сумма).")
            }
            CoreError::Address(AddressError::WrongNetwork) => pick("Address: it belongs to another network.", "Адрес: он из другой сети."),
            CoreError::Amount => pick("Amount: write a number like 1.5 (up to 8 decimals).", "Сумма: введите число вида 1.5 (до 8 знаков после точки)."),
            CoreError::Wallet(e) => match e {
                WalletError::BadPhrase => pick("Not a valid 24-word recovery phrase.", "Это не корректная фраза из 24 слов."),
                WalletError::ZeroAmount => pick("Nothing to send: the amount is zero.", "Нечего отправлять: сумма равна нулю."),
                WalletError::MemoTooLong => pick("The note is too long.", "Заметка слишком длинная."),
                WalletError::Insufficient { have, need } => {
                    if ru {
                        format!("Не хватает монет: доступно {} NTH, нужно {} NTH с комиссией. Уменьшите сумму, выберите комиссию пониже или отметьте «Отправить всё».", coins(*have), coins(*need))
                    } else {
                        format!("Not enough spendable coins: {} NTH available, {} NTH needed with the fee. Lower the amount, pick a lower fee, or tick Send everything.", coins(*have), coins(*need))
                    }
                }
                WalletError::TooLarge => pick("The transaction would be too large; send in smaller parts.", "Транзакция получится слишком большой; отправьте частями."),
                WalletError::Dust(d) => {
                    if ru {
                        format!("Сумма меньше минимальной ({} NTH).", coins(*d))
                    } else {
                        format!("The amount is below the minimum ({} NTH).", coins(*d))
                    }
                }
                WalletError::NoSuchBranch => pick("This way of spending is not part of the address.", "Такого способа траты у адреса нет."),
                WalletError::WrongSecret => pick("The secret is missing or does not match.", "Секрет не указан или не подходит."),
            },
            CoreError::Refused(e) => {
                let why = match e {
                    MempoolError::AlreadyKnown => pick("it is already waiting in the pool", "она уже ждёт в пуле"),
                    MempoolError::MissingInput | MempoolError::Conflict(_) => {
                        pick("a coin it spends is already spent; wait for the previous payment to confirm", "монета уже потрачена; дождитесь подтверждения прошлого платежа")
                    }
                    MempoolError::Immature => pick("a mined coin is not mature yet", "намайненная монета ещё не созрела"),
                    MempoolError::FeeTooLow { .. } | MempoolError::MempoolFull => {
                        pick("the fee is too low; pick Normal or Fast and send again", "слишком низкая комиссия; выберите «Обычная» или «Быстрая» и отправьте снова")
                    }
                    MempoolError::Dust => pick("an output is below the minimum", "выход меньше минимальной суммы"),
                    MempoolError::TooLarge | MempoolError::Tx(TxError::TxTooLarge) => pick("it is too large", "она слишком большая"),
                    MempoolError::MemoTooLarge | MempoolError::Tx(TxError::MemoTooLarge) => pick("the note is too long", "заметка слишком длинная"),
                    MempoolError::TimeLocked | MempoolError::NotFinal => pick("the coins are still time-locked", "монеты ещё заблокированы по времени"),
                    MempoolError::BadPreimage => pick("the secret does not match", "секрет не подходит"),
                    other => {
                        if ru {
                            format!("ошибка проверки ({other})")
                        } else {
                            other.to_string()
                        }
                    }
                };
                if ru { format!("Сеть не приняла транзакцию: {why}.") } else { format!("The network refused it: {why}.") }
            }
            CoreError::Contract(en, r) => {
                // Sentence case and a full stop, like every other message.
                let t = pick(en, r);
                let mut c = t.chars();
                let first = c.next().map(|f| f.to_uppercase().collect::<String>()).unwrap_or_default();
                let rest: String = c.collect();
                if rest.ends_with(['.', ')']) { format!("{first}{rest}") } else { format!("{first}{rest}.") }
            }
            CoreError::Pst(e) => match e {
                PstError::Unreadable => {
                    pick("Not a payment for signing, or damaged in copying: copy the whole text again.", "Это не платёж для подписи, или он повреждён при копировании: скопируйте весь текст заново.")
                }
                PstError::Different => pick("These are copies of two different payments.", "Это копии двух разных платежей."),
                PstError::BadSignature => pick("A signature in it is invalid: do not use this copy.", "Подпись в нём неверна: не используйте эту копию."),
                PstError::Incomplete(n) => {
                    if ru {
                        format!("Не хватает подписей: {n}.")
                    } else {
                        format!("Signatures still missing: {n}.")
                    }
                }
                PstError::Invalid(why) => {
                    if ru {
                        format!("Платёж неверен: {why}.")
                    } else {
                        format!("The payment is invalid: {why}.")
                    }
                }
            },
            CoreError::TooManyAddresses => pick("This wallet already uses the largest number of addresses.", "У кошелька уже максимальное число адресов."),
            CoreError::Io(e) => e.clone(),
            CoreError::Locked => pick("The wallet is locked. Unlock it with its password, then try again.", "Кошелёк заблокирован. Разблокируйте его паролем и повторите."),
        }
    }
}

pub(crate) fn reserved(node: &Node, utxos: &[(OutPoint, UtxoEntry)]) -> HashSet<OutPoint> {
    node.with_mempool(|m| utxos.iter().filter(|(op, _)| m.spender_of(op).is_some()).map(|(op, _)| *op).collect())
}

/// How a transaction looks from this wallet: mined, received, sent, or none of the three.
fn classify(net: &Net, mine: &HashSet<Hash256>, tx: &Transaction) -> Option<ActRow> {
    let mine_out: u64 = tx.outputs.iter().filter(|o| mine.contains(&o.lock)).map(|o| o.value).sum();
    let attachment = Attachment::decode(&tx.memo).map(Arc::new);
    let memo = match &attachment {
        Some(a) => a.note.clone(),
        None => nothings_chain::tx::memo_text(&tx.memo).unwrap_or_default(),
    };
    let txid: String = tx.txid().iter().map(|x| format!("{x:02x}")).collect();
    let row =
        |kind, amount, counterparty: String| ActRow { kind, amount, counterparty, memo: memo.clone(), attachment: attachment.clone(), height: None, time: None, confirmations: 0, txid: txid.clone() };
    if tx.is_coinbase() {
        return (mine_out > 0).then(|| row("mined", mine_out, String::new()));
    }
    let from_me = tx.inputs.iter().any(|i| i.claimed_lock().is_some_and(|l| mine.contains(&l)));
    if from_me {
        let others: Vec<_> = tx.outputs.iter().filter(|o| !mine.contains(&o.lock)).collect();
        let sent: u64 = others.iter().map(|o| o.value).sum();
        let to = others.first().map(|o| address::encode(&net.params, &o.lock)).unwrap_or_default();
        Some(if others.is_empty() { row("self", 0, String::new()) } else { row("sent", sent, to) })
    } else if mine_out > 0 {
        Some(row("received", mine_out, String::new()))
    } else {
        None
    }
}

/// The wallet's view of the chain, rebuilt when the tip, the pool or the address list changes.
struct WalletCache {
    tip: Hash256,
    pool: usize,
    addresses: usize,
    balance: Balance,
    activity: Vec<ActRow>,
    utxos: Vec<UtxoRow>,
    by_address: Vec<AddrRow>,
    contracts_rev: u64,
    key_known: bool,
    contracts: Vec<ContractRow>,
    unknown_votes: u64,
}

/// What the refresh thread looks at.
struct Watch {
    node: Arc<Node>,
    net: Arc<Net>,
    locks: Arc<Mutex<Vec<Hash256>>>,
    contracts: Arc<Mutex<Vec<Contract>>>,
    contracts_rev: Arc<AtomicU64>,
    my_key: Arc<Mutex<Option<Vec<u8>>>>,
    dir: PathBuf,
}

/// Nonblocks searched for a swap secret in one refresh, while a search is behind.
const SCAN_CHUNK: u64 = 2_000;
/// A search that moved on by this many nonblocks is written down (a restart then does not
/// search them again); smaller steps stay in memory.
const SCAN_SAVE_STEP: u64 = 1_000;

/// What looking after the contracts did in one refresh.
struct ContractWatch {
    rows: Vec<ContractRow>,
    /// The search for a secret has not reached the tip yet: refresh again soon.
    behind: bool,
    settled: Vec<Settled>,
}

/// A swap finished by the refresh thread: claimed with the public secret, or taken back.
struct Settled {
    name: String,
    claim: bool,
    result: Result<String, String>,
}

/// Rows for the contracts, after picking up any hash-lock secret revealed in the pool or on
/// the chain (the other side of a swap claimed its coins: the same secret claims ours), and
/// after finishing the swaps that can be finished.
///
/// The chain is searched from where each contract could first have been used, not just the
/// last nonblocks: a wallet that was closed for a week still finds the secret, while there
/// is time to use it. A long search is done in steps of `SCAN_CHUNK`.
fn contract_rows(w: &Watch, height: u64) -> ContractWatch {
    let node = &w.node;
    let mut list = w.contracts.lock().unwrap().clone();
    if list.is_empty() {
        return ContractWatch { rows: Vec::new(), behind: false, settled: Vec::new() };
    }
    let mut behind = false;
    if let Some(from) = list.iter().filter(|c| c.hashlock().is_some() && c.secret.is_none()).map(|c| c.scan_from).min() {
        // The last nonblocks are always searched again: a reorganization may have put a
        // claim into them that was not there before.
        let from = from.min(height.saturating_sub(ACTIVITY_BLOCKS));
        let end = height.min(from.saturating_add(SCAN_CHUNK - 1));
        behind = end < height;
        let mut txs: Vec<Transaction> = node.with_mempool(|m| m.txids().iter().filter_map(|id| m.get(id)).map(|t| Transaction::clone(&t)).collect());
        node.with_chain(|pc| {
            let c = pc.chain();
            for h in from..=end {
                if let Some(nb) = c.hash_at(h).and_then(|hash| c.nonblock(&hash)) {
                    txs.extend(nb.txs.iter().skip(1).cloned());
                }
            }
        });
        let found = contracts::revealed(&txs);
        let next = (end + 1).saturating_sub(ACTIVITY_BLOCKS);
        let mut stored = w.contracts.lock().unwrap();
        let mut save = false;
        for c in stored.iter_mut().filter(|c| c.hashlock().is_some() && c.secret.is_none()) {
            if let Some(s) = c.hashlock().and_then(|h| found.get(&h)) {
                c.secret = Some(*s);
                c.public = true;
                save = true;
            } else if c.scan_from <= end + 1 && next > c.scan_from {
                save |= behind || next - c.scan_from >= SCAN_SAVE_STEP;
                c.scan_from = next;
            }
        }
        if save {
            let _ = contracts::save(&w.dir, w.net.name, &stored);
        }
        list = stored.clone();
    }
    let clocks: Vec<Hash256> = list.iter().map(|c| c.policy.lock()).collect();
    let u = my_utxos(node, &clocks);
    let mut held = reserved(node, &u);
    let mtp = node.with_chain(|pc| pc.chain().median_time_past(&pc.chain().tip_hash()).unwrap_or(0));
    let settled = settle_swaps(w, &list, &u, &held, height, mtp);
    if settled.iter().any(|s| s.result.is_ok()) {
        held = reserved(node, &u);
    }
    let key = w.my_key.lock().unwrap().clone();
    ContractWatch { rows: contracts::rows(&list, &w.net, key.as_deref(), &u, &held, height + 1, mtp), behind, settled }
}

/// Finish swaps without the owner: claim the coins of a swap contract this wallet receives
/// in once its secret is public (the other side already used it on its own contract, so
/// claiming gives nothing away), and take back the coins of one it paid into once the
/// refund time has come. Everything goes to the wallet's first address in one output.
///
/// A secret this wallet made itself is never used here: revealing it lets the partner take
/// our side, so the owner first checks that the partner paid what was agreed and then
/// claims by hand. Each refresh tries again while the coins are unspent, so a claim that a
/// reorganization dropped is made again.
fn settle_swaps(w: &Watch, list: &[Contract], u: &[(OutPoint, UtxoEntry)], held: &HashSet<OutPoint>, height: u64, mtp: u64) -> Vec<Settled> {
    let params = &w.net.params;
    let next = height + 1;
    let ready = |lock: &Hash256, b: &nothings_chain::policy::Branch| {
        u.iter().any(|(op, e)| e.out.lock == *lock && !held.contains(op) && !(e.coinbase && next.saturating_sub(e.height) < params.coinbase_maturity) && wallet::branch_ready(b, e.height, next, mtp))
    };
    // (contract, branch, secret, receiver or refund key, claim?)
    let mut todo = Vec::new();
    for c in list {
        let Some(h) = contracts::htlc_parts(&c.policy) else { continue };
        let lock = c.policy.lock();
        if let (Some(secret), true) = (c.secret, c.public)
            && ready(&lock, &c.policy.branches[0])
        {
            todo.push((c, 0, Some(secret), h.receiver.to_vec(), true));
        }
        if ready(&lock, &c.policy.branches[1]) {
            todo.push((c, 1, None, h.refund.to_vec(), false));
        }
    }
    if todo.is_empty() {
        return Vec::new();
    }
    let Ok(keys) = load_wallet(&w.dir) else { return Vec::new() };
    let me = keys.public_key(0);
    w.my_key.lock().unwrap().get_or_insert_with(|| me.clone());
    let to = w.locks.lock().unwrap()[0];
    let rate = w.node.with_mempool(|m| m.estimate_fee_rate(1));
    let dust = MempoolConfig::for_params(params).dust_limit;
    todo.into_iter()
        .filter(|t| t.3 == me)
        .map(|(c, branch, secret, _, claim)| {
            let lock = c.policy.lock();
            let result = wallet::policy_sweep(params, &c.policy, branch, secret, u, held, next, mtp, to, rate, dust)
                .map_err(|e| e.to_string())
                .and_then(|mut pst| {
                    keys.sign_pst_from(&mut pst, params, &lock);
                    pst.finish(params.chain_id).map_err(|e| e.to_string())
                })
                .and_then(|tx| w.node.submit_tx(tx).map(|a| a.txid.iter().map(|x| format!("{x:02x}")).collect()).map_err(|e| e.to_string()));
            Settled { name: c.name.clone(), claim, result }
        })
        .collect()
}

fn refresh_loop(w: Watch, snap: Arc<Mutex<Snapshot>>, miner: Arc<Mutex<Option<Miner>>>, busy: Arc<AtomicBool>, stop: Arc<AtomicBool>, not_closed: Option<String>, repaint: impl Fn()) {
    let (node, net, locks) = (w.node.clone(), w.net.clone(), w.locks.clone());
    let mut cache: Option<WalletCache> = None;
    let mut blocks: Vec<BlockRow> = Vec::new();
    let mut blocks_tip: Option<Hash256> = None;
    let mut history: VecDeque<f32> = VecDeque::new();
    let mut mempool_history: VecDeque<f32> = VecDeque::new();
    let mut last: Option<(u64, Instant)> = None;
    let mut log: VecDeque<LogLine> = VecDeque::new();
    let mut seen_height: Option<u64> = None;
    let mut seen_peers: HashSet<SocketAddr> = HashSet::new();
    let (mut was_mining, mut seen_stale, mut was_fatal) = (false, 0u64, false);
    // A swap secret search that is behind, and the last failure to finish each swap (said
    // once, not on every refresh).
    let mut scan_behind = false;
    let mut settle_failed: HashMap<String, String> = HashMap::new();
    let write = |log: &mut VecDeque<LogLine>, kind, text: String, ru: String| {
        log.push_back(LogLine { time: now(), kind, text, ru });
        while log.len() > LOG_LINES {
            log.pop_front();
        }
    };
    if let Some(e) = not_closed {
        write(
            &mut log,
            LogKind::Warn,
            format!("{e}: other accounts on this computer may be able to read the wallet phrase in {}", w.dir.display()),
            format!("{e}: другие учётные записи этого компьютера могут прочитать фразу кошелька в {}", w.dir.display()),
        );
    }
    while !stop.load(Ordering::Relaxed) {
        let (tip, height, bits) = node.with_chain(|pc| {
            let c = pc.chain();
            (c.tip_hash(), c.height(), c.next_bits(&c.tip_hash()).unwrap_or(0))
        });
        let pool = node.with_mempool(|m| m.len());
        let my_locks = locks.lock().unwrap().clone();
        let lock = my_locks[0];
        let mine: HashSet<Hash256> = my_locks.iter().copied().collect();

        // The UTXO scan and the activity list are linear: redo them only when the tip, the pool
        // or the address list changed.
        let rev = w.contracts_rev.load(Ordering::SeqCst);
        let key_known = w.my_key.lock().unwrap().is_some();
        let stale = scan_behind || !matches!(&cache, Some(c) if c.tip == tip && c.pool == pool && c.addresses == my_locks.len() && c.contracts_rev == rev && c.key_known == key_known);
        if stale {
            let u = my_utxos(&node, &my_locks);
            let held = reserved(&node, &u);
            let maturity = net.params.coinbase_maturity;
            let b = balance_of(&my_locks, &u, &held, height + 1, maturity);
            let mut utxo_rows: Vec<UtxoRow> = u
                .iter()
                .map(|(op, e)| UtxoRow {
                    txid: op.txid.iter().map(|x| format!("{x:02x}")).collect(),
                    vout: op.vout,
                    value: e.out.value,
                    address: my_locks.iter().position(|l| *l == e.out.lock).unwrap_or(0),
                    height: e.height,
                    confirmations: (height + 1).saturating_sub(e.height),
                    coinbase: e.coinbase,
                    maturing: e.coinbase && (height + 1).saturating_sub(e.height) < maturity,
                    reserved: held.contains(op),
                })
                .collect();
            utxo_rows.sort_by(|a, b| b.height.cmp(&a.height).then(b.value.cmp(&a.value)));
            let addr_rows: Vec<AddrRow> = my_locks
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let mine_rows = utxo_rows.iter().filter(|r| r.address == i);
                    let (mut spendable, mut immature, mut n) = (0u64, 0u64, 0usize);
                    for r in mine_rows {
                        n += 1;
                        if r.maturing {
                            immature += r.value;
                        } else if !r.reserved {
                            spendable += r.value;
                        }
                    }
                    AddrRow { address: address::encode(&net.params, l), spendable, immature, coins: n }
                })
                .collect();
            let mut rows: Vec<ActRow> = Vec::new();
            let pending: Vec<ActRow> = node.with_mempool(|m| m.txids().iter().filter_map(|id| m.get(id)).filter_map(|tx| classify(&net, &mine, &tx)).collect());
            rows.extend(pending);
            node.with_chain(|pc| {
                let c = pc.chain();
                for h in (height.saturating_sub(ACTIVITY_BLOCKS)..=height).rev() {
                    let Some(nb) = c.hash_at(h).and_then(|hash| c.nonblock(&hash)) else { continue };
                    for tx in &nb.txs {
                        if let Some(mut r) = classify(&net, &mine, tx) {
                            r.height = Some(h);
                            r.time = Some(nb.header.time);
                            r.confirmations = height - h + 1;
                            rows.push(r);
                        }
                    }
                    if rows.len() >= 60 {
                        break;
                    }
                }
            });
            let ContractWatch { rows: contracts, behind, settled } = contract_rows(&w, height);
            scan_behind = behind;
            for s in settled {
                let (what_en, what_ru) = if s.claim { ("claimed the swap", "обмен получен") } else { ("took back the swap", "обмен возвращён") };
                match s.result {
                    Ok(txid) => {
                        settle_failed.remove(&s.name);
                        write(&mut log, LogKind::Info, format!("{what_en} «{}»: transaction {txid}", s.name), format!("{what_ru} «{}»: транзакция {txid}", s.name));
                    }
                    Err(e) if settle_failed.get(&s.name) != Some(&e) => {
                        let (en, ru) = if s.claim {
                            ("cannot claim the swap", "не удаётся получить обмен")
                        } else {
                            ("cannot take back the swap", "не удаётся вернуть обмен")
                        };
                        write(&mut log, LogKind::Warn, format!("{en} «{}»: {e}", s.name), format!("{ru} «{}»: {e}", s.name));
                        settle_failed.insert(s.name, e);
                    }
                    Err(_) => {}
                }
            }
            let unknown_votes = node.with_chain(|pc| pc.chain().unknown_votes(100));
            cache = Some(WalletCache {
                tip,
                pool,
                addresses: my_locks.len(),
                balance: b,
                activity: rows,
                utxos: utxo_rows,
                by_address: addr_rows,
                contracts_rev: rev,
                key_known,
                contracts,
                unknown_votes,
            });
        }
        if blocks_tip != Some(tip) {
            blocks = node.with_chain(|pc| {
                let c = pc.chain();
                (0..=height.min(24))
                    .filter_map(|i| {
                        let h = height - i;
                        let hash = c.hash_at(h)?;
                        let nb = c.nonblock(&hash)?;
                        Some(BlockRow {
                            height: h,
                            hash: hex8(&hash),
                            time: nb.header.time,
                            txs: nb.txs.len(),
                            mine: nb.txs[0].outputs.iter().any(|o| o.lock == lock),
                            reward: nb.txs[0].outputs.iter().map(|o| o.value).sum(),
                        })
                    })
                    .collect()
            });
            blocks_tip = Some(tip);
        }

        // Mining numbers.
        let (mut mining, mut rate, mut found, mut stale_n) = (false, 0.0, 0, 0);
        if let Some(m) = miner.lock().unwrap().as_ref() {
            mining = true;
            let hashes = m.stats.hashes.load(Ordering::Relaxed);
            let t = Instant::now();
            if let Some((h0, t0)) = last {
                let dt = t.duration_since(t0).as_secs_f64();
                if dt > 0.0 {
                    rate = hashes.saturating_sub(h0) as f64 / dt;
                }
            }
            last = Some((hashes, t));
            found = m.stats.found.load(Ordering::Relaxed);
            stale_n = m.stats.stale.load(Ordering::Relaxed);
        } else {
            last = None;
        }
        history.push_back(rate as f32);
        mempool_history.push_back(pool as f32);
        while history.len() > HISTORY {
            history.pop_front();
        }
        while mempool_history.len() > HISTORY {
            mempool_history.pop_front();
        }

        // The journal: what changed since the last look.
        let peers = node.peers();
        match seen_height {
            None => write(&mut log, LogKind::Info, format!("chain opened at height {height}"), format!("цепочка открыта на высоте {height}")),
            Some(before) if height > before => {
                for b in blocks.iter().filter(|b| b.height > before).rev().take(5) {
                    let (kind, who, ru) = if b.mine { (LogKind::Found, "found", "найден") } else { (LogKind::Block, "block", "блок") };
                    write(&mut log, kind, format!("{who} {} · {} txs · {} NTH", b.height, b.txs, coins(b.reward)), format!("{ru} {} · {} тр. · {} NTH", b.height, b.txs, coins(b.reward)));
                }
            }
            Some(before) if height < before => write(&mut log, LogKind::Warn, format!("reorganised back to height {height}"), format!("реорганизация: откат до высоты {height}")),
            _ => {}
        }
        seen_height = Some(height);
        let now_peers: HashSet<SocketAddr> = peers.iter().map(|p| p.0).collect();
        for p in peers.iter().filter(|p| !seen_peers.contains(&p.0)) {
            write(
                &mut log,
                LogKind::Peer,
                format!("peer {} {} · height {}", p.0, if p.2 { "connected to us" } else { "connected" }, p.1),
                format!("пир {} {} · высота {}", p.0, if p.2 { "подключился к нам" } else { "подключён" }, p.1),
            );
        }
        for gone in seen_peers.difference(&now_peers) {
            write(&mut log, LogKind::Peer, format!("peer {gone} left"), format!("пир {gone} отключился"));
        }
        seen_peers = now_peers;
        if mining != was_mining {
            let (en, ru) = if mining { ("mining started", "майнинг запущен") } else { ("mining stopped", "майнинг остановлен") };
            write(&mut log, LogKind::Info, en.into(), ru.into());
            was_mining = mining;
            seen_stale = stale_n;
        }
        if stale_n > seen_stale {
            write(&mut log, LogKind::Warn, "stale: another node found that nonblock first".into(), "опоздали: другой узел нашёл этот блок раньше".into());
            seen_stale = stale_n;
        }
        let fatal = node.fatal_error();
        if let (Some(e), false) = (&fatal, was_fatal) {
            write(&mut log, LogKind::Warn, format!("node stopped: {e}"), format!("узел остановлен: {e}"));
            was_fatal = true;
        }
        let WalletCache { balance: bal, activity: rows, utxos: utxo_rows, by_address: addr_rows, contracts, unknown_votes, .. } = cache.as_ref().expect("cache filled above");
        let s = Snapshot {
            height,
            best_peer_height: peers.iter().map(|p| p.1).max().unwrap_or(0),
            peers,
            mempool: pool,
            spendable: bal.spendable,
            immature: bal.immature,
            fee_rates: node.with_mempool(|m| [m.fee_rate_for(FeeSpeed::Slow), m.fee_rate_for(FeeSpeed::Normal), m.fee_rate_for(FeeSpeed::Fast)]),
            bans: {
                let t = now();
                let mut b: Vec<_> = node.recent_bans().into_iter().filter(|b| b.until > t).map(|b| (b.ip, b.until, b.why)).collect();
                b.dedup_by_key(|x| x.0);
                b
            },
            blocks: blocks.clone(),
            activity: rows
                .iter()
                .map(|r| ActRow {
                    kind: r.kind,
                    amount: r.amount,
                    counterparty: r.counterparty.clone(),
                    memo: r.memo.clone(),
                    attachment: r.attachment.clone(),
                    height: r.height,
                    time: r.time,
                    confirmations: r.confirmations,
                    txid: r.txid.clone(),
                })
                .collect(),
            utxos: utxo_rows.iter().map(|r| UtxoRow { txid: r.txid.clone(), ..*r }).collect(),
            addresses: addr_rows.iter().map(|r| AddrRow { address: r.address.clone(), ..*r }).collect(),
            mining,
            mining_busy: busy.load(Ordering::Relaxed),
            hashrate: rate,
            found,
            stale: stale_n,
            eta_secs: (mining && rate > 1.0 && bits != 0).then(|| work_f64(bits) / rate),
            history: history.clone(),
            mempool_history: mempool_history.clone(),
            gaps: blocks.windows(2).rev().map(|w| w[0].time.saturating_sub(w[1].time) as f32).collect(),
            difficulty: if bits == 0 { 0.0 } else { work_f64(bits) / work_f64(0x1d00_ffff) },
            log: log.iter().cloned().collect(),
            fatal,
            contracts: contracts.clone(),
            unknown_votes: *unknown_votes,
        };

        *snap.lock().unwrap() = s;
        repaint();
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picked_folder_gets_its_own_subfolder_unless_it_is_ours() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(data_dir_in(root.path()), root.path()); // empty: use as it is
        std::fs::write(root.path().join("photo.jpg"), b"x").unwrap();
        assert_eq!(data_dir_in(root.path()), root.path().join("Nothings"));
        std::fs::write(root.path().join("wallet.phrase"), b"x").unwrap();
        assert_eq!(data_dir_in(root.path()), root.path()); // already a data folder
        assert!(free_space(&root.path().join("not/yet/made")).is_some());
        assert!(check_dir(&root.path().join("new")).is_ok());
    }

    #[test]
    fn errors_follow_the_language() {
        let e = CoreError::Address(AddressError::Invalid);
        assert!(e.text(Lang::Ru).starts_with("Адрес: неверный адрес"));
        assert!(e.text(Lang::En).starts_with("Address: not a valid address"));
        let short = CoreError::Wallet(WalletError::Insufficient { have: COIN, need: 2 * COIN });
        assert!(short.text(Lang::Ru).starts_with("Не хватает монет: доступно 1 NTH, нужно 2 NTH с комиссией."));
    }

    #[test]
    fn settings_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Config::load(dir.path());
        assert_eq!((c.theme, c.zoom, c.show_intro), (Theme::System, 1.0, true));
        c.theme = Theme::Light;
        c.zoom = 1.25;
        c.show_intro = false;
        c.lang = Lang::Ru;
        assert_eq!((c.lock_minutes, c.check_updates), (15, None), "updates are asked about, not assumed");
        c.lock_minutes = 5;
        c.check_updates = Some(true);
        c.skip_version = "0.3.0".into();
        c.save(dir.path());
        let back = Config::load(dir.path());
        assert_eq!(back.zoom, 1.25);
        assert_eq!((back.theme, back.zoom, back.show_intro, back.lang), (Theme::Light, 1.25, false, Lang::Ru));
        assert_eq!((back.lock_minutes, back.check_updates, back.skip_version.as_str()), (5, Some(true), "0.3.0"));
    }

    #[test]
    fn a_password_locks_the_wallet_file_and_the_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (w, phrase) = Wallet::generate();
        write_wallet(dir.path(), &w, Some("long enough pw")).unwrap();
        let file = std::fs::read_to_string(phrase_path(dir.path())).unwrap();
        assert!(vault::is_sealed(&file) && !file.contains(phrase.split(' ').next().unwrap()));
        assert!(wallet_sealed(dir.path()));
        // Made with a password: unlocked until locked.
        assert!(is_unlocked(dir.path()));
        lock_wallet(dir.path());
        assert!(!is_unlocked(dir.path()));
        assert!(matches!(wallet_for(dir.path()), Err(CoreError::Locked)));
        assert_eq!(unlock(dir.path(), "wrong password"), Err(PasswordError::Wrong));
        unlock(dir.path(), "long enough pw").unwrap();
        assert_eq!(wallet_for(dir.path()).unwrap().address(&network(Network::Regtest).params), w.address(&network(Network::Regtest).params));
        assert!(check_password(dir.path(), "long enough pw") && !check_password(dir.path(), "nope"));
        assert_eq!(*show_phrase(dir.path(), "long enough pw").unwrap(), *phrase);
        // Change it, then take it off.
        assert_eq!(set_password(dir.path(), "long enough pw", Some("short")), Err(PasswordError::TooShort));
        assert_eq!(set_password(dir.path(), "wrong password", Some("another one!")), Err(PasswordError::Wrong));
        set_password(dir.path(), "long enough pw", Some("another one!")).unwrap();
        assert!(!check_password(dir.path(), "long enough pw") && check_password(dir.path(), "another one!"));
        set_password(dir.path(), "another one!", None).unwrap();
        assert!(!wallet_sealed(dir.path()) && is_unlocked(dir.path()));
        assert_eq!(std::fs::read_to_string(phrase_path(dir.path())).unwrap().trim(), phrase.as_str());
        lock_wallet(dir.path());
    }

    /// Mine a nonblock on the node's tip: the coinbase pays `outs` (the rest to nobody).
    fn mine_on(core: &Core, outs: &[(Hash256, u64)], txs: Vec<Transaction>) {
        use nothings_chain::nonblock::{Nonblock, NonblockHeader};
        use nothings_chain::tx::TxOut;
        let (prev, height, bits, time) = core.node.with_chain(|pc| {
            let c = pc.chain();
            let tip = c.tip_hash();
            (tip, c.height() + 1, c.next_bits(&tip).unwrap(), c.nonblock(&tip).unwrap().header.time + c.params.target_spacing_secs)
        });
        let outputs = if outs.is_empty() { vec![TxOut { value: 1, lock: [0xee; 32] }] } else { outs.iter().map(|(lock, value)| TxOut { value: *value, lock: *lock }).collect() };
        let mut all = vec![Transaction::new_coinbase(height, outputs)];
        all.extend(txs);
        let mut b = Nonblock { header: NonblockHeader { version: Nonblock::VERSION, prev, merkle_root: [0; 32], time, bits, nonce: 0 }, txs: all };
        b.header.merkle_root = b.compute_merkle_root().unwrap();
        assert!(b.mine());
        core.node.submit_nonblock(&b).unwrap();
    }

    fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
        let t = Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(60), "timed out waiting: {what}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// A payment carries a picture at the fast fee, the receiver's activity shows the file,
    /// and "send everything" leaves the wallet empty. A locked wallet signs nothing.
    #[test]
    fn a_payment_carries_a_file_and_send_all_empties_the_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let (me, _) = Wallet::generate();
        write_wallet(dir.path(), &me, Some("a good password")).unwrap();
        let mut cfg = Config::load(dir.path());
        cfg.incoming = false;
        cfg.connect.clear();
        let core = Core::start(dir.path(), Network::Regtest, &cfg, || {}).unwrap();
        let params = core.net.params.clone();
        // Two coins to the wallet, matured.
        let v = params.subsidy(1) / 2;
        mine_on(&core, &[(me.lock(), v), (me.lock(), v)], vec![]);
        for _ in 0..params.coinbase_maturity {
            mine_on(&core, &[], vec![]);
        }
        wait_for("the coins", || core.snap.lock().unwrap().spendable == 2 * v);

        // A picture to ourselves (the second address), at the fast fee.
        let second = core.new_address().unwrap();
        let png = {
            let img = image::RgbImage::from_fn(900, 600, |x, y| image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x * y) % 239) as u8]));
            let mut out = Vec::new();
            image::DynamicImage::ImageRgb8(img).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
            out
        };
        let packed = crate::files::pack_bytes("photo.png", png, "look").unwrap();
        let fast = core.prepare_send(&SendRequest { to: &second, amount: "1", memo: &packed.memo, speed: FeeSpeed::Fast, all: false }).unwrap();
        let normal = core.prepare_send(&SendRequest { to: &second, amount: "1", memo: &packed.memo, speed: FeeSpeed::Normal, all: false }).unwrap();
        assert!(fast.rate > normal.rate && fast.fee > normal.fee, "fast pays more: {} vs {}", fast.fee, normal.fee);
        assert_eq!(fast.amount, COIN);
        // Locked: nothing is signed.
        lock_wallet(dir.path());
        assert!(matches!(core.send_quote(fast), Err(CoreError::Locked)));
        unlock(dir.path(), "a good password").unwrap();
        let q = core.prepare_send(&SendRequest { to: &second, amount: "1", memo: &packed.memo, speed: FeeSpeed::Fast, all: false }).unwrap();
        core.send_quote(q).unwrap();
        wait_for("the payment in the pool", || core.node.with_mempool(|m| m.len()) == 1);
        let tx = core.node.with_mempool(|m| m.txids().into_iter().filter_map(|id| m.get(&id)).next().unwrap());
        mine_on(&core, &[], vec![(*tx).clone()]);
        wait_for("the file in the activity", || core.snap.lock().unwrap().activity.iter().any(|r| r.attachment.as_ref().is_some_and(|a| a.name == "photo.jpg" && a.note == "look")));

        // Everything, to a stranger.
        let stranger = address::encode(&params, &[7; 32]);
        let all = core.prepare_send(&SendRequest { to: &stranger, amount: "", memo: b"", speed: FeeSpeed::Normal, all: true }).unwrap();
        assert_eq!(all.pst.tx.outputs.len(), 1);
        let spendable = core.snap.lock().unwrap().spendable;
        assert_eq!(all.amount + all.fee, spendable, "nothing is left behind");
        core.send_quote(all).unwrap();
        lock_wallet(dir.path());
    }

    /// A swap finishes by itself: the receiver's coins are claimed once the partner has used
    /// the secret, even 200 nonblocks back (past the window the activity list looks at),
    /// and the payer's coins come back after the timeout. A secret this wallet made itself
    /// is never revealed without the owner.
    #[test]
    fn swaps_finish_by_themselves_but_never_reveal_our_own_secret() {
        use nothings_chain::hash::sha256;
        use nothings_chain::policy::Policy;
        let dir = tempfile::tempdir().unwrap();
        let (me, _) = Wallet::generate();
        write_wallet(dir.path(), &me, None).unwrap();
        let (partner, _) = Wallet::generate();
        let mut cfg = Config::load(dir.path());
        cfg.incoming = false;
        cfg.connect.clear();
        let core = Core::start(dir.path(), Network::Regtest, &cfg, || {}).unwrap();
        let params = core.net.params.clone();
        let (my_key, their_key) = (me.public_key(0), partner.public_key(0));

        // Our own swap, with a secret made here, that the partner funds.
        let own_addr = core.create_htlc("own", false, &wallet::key_to_text(&their_key), "", "5000").unwrap();
        let own = address::decode(&params, &own_addr).unwrap();
        // The partner's side of a swap: they claim with the secret, which shows it to us.
        let secret = [5u8; 32];
        let theirs = Policy::htlc(sha256(&secret), their_key.clone(), my_key.clone(), 9_000).unwrap();
        // Our side of that swap, which they funded: ours to claim once the secret is out.
        let ours = Policy::htlc(sha256(&secret), my_key.clone(), their_key.clone(), 10_000).unwrap();
        // A swap we paid into whose partner never claimed: ours again from height 150.
        let lapsed = Policy::htlc(sha256(&[6u8; 32]), their_key.clone(), my_key.clone(), 150).unwrap();
        let v = params.subsidy(1) / 5;
        mine_on(&core, &[(theirs.lock(), v), (ours.lock(), v), (lapsed.lock(), v), (own, v)], vec![]);
        for _ in 0..params.coinbase_maturity {
            mine_on(&core, &[], vec![]);
        }

        // The partner claims their side, revealing the secret...
        let utxos = my_utxos(&core.node, &[theirs.lock()]);
        let next = core.node.with_chain(|pc| pc.chain().height()) + 1;
        let mut pst = wallet::policy_sweep(&params, &theirs, 0, Some(secret), &utxos, &HashSet::new(), next, 0, partner.lock(), 100_000, 1_000).unwrap();
        assert_eq!(partner.sign_pst_from(&mut pst, &params, &theirs.lock()), 1);
        mine_on(&core, &[], vec![pst.finish(params.chain_id).unwrap()]);
        // ...long before this wallet hears of the swap.
        for _ in 0..200 {
            mine_on(&core, &[], vec![]);
        }
        assert!(core.node.with_chain(|pc| pc.chain().height()) > 150, "the refund time has come");
        core.import_contract("ours", &wallet::policy_to_text(&ours)).unwrap();
        core.import_contract("lapsed", &wallet::policy_to_text(&lapsed)).unwrap();

        let spent_to_me = |lock: Hash256| {
            let coins = my_utxos(&core.node, &[lock]);
            core.node.with_mempool(|m| coins.iter().any(|(op, _)| m.spender_of(op).and_then(|id| m.get(&id)).is_some_and(|tx| tx.outputs.len() == 1 && tx.outputs[0].lock == me.lock())))
        };
        wait_for("the claim with the public secret", || spent_to_me(ours.lock()));
        wait_for("the refund after the timeout", || spent_to_me(lapsed.lock()));
        let c = core.contracts().into_iter().find(|c| c.name == "ours").unwrap();
        assert_eq!((c.secret, c.public), (Some(secret), true), "the secret was found 200 nonblocks back");

        // Our own secret stays ours: a few more refreshes, and the coin is still untouched.
        for _ in 0..3 {
            mine_on(&core, &[], vec![]);
            thread::sleep(Duration::from_millis(1_200));
        }
        let own_coin = my_utxos(&core.node, &[own]);
        assert_eq!(own_coin.len(), 1);
        assert!(core.node.with_mempool(|m| m.spender_of(&own_coin[0].0).is_none()), "a secret this wallet made is not revealed by itself");
        let own_contract = core.contracts().into_iter().find(|c| c.name == "own").unwrap();
        assert!(own_contract.secret.is_some() && !own_contract.public);
    }

    /// The side without the secret must be able to take back its coins well before the
    /// partner can: otherwise the partner claims at the last moment and takes both sides.
    #[test]
    fn a_swap_with_unsafe_refund_times_is_refused() {
        use nothings_chain::hash::sha256;
        use nothings_chain::policy::Policy;
        let dir = tempfile::tempdir().unwrap();
        let (me, _) = Wallet::generate();
        write_wallet(dir.path(), &me, None).unwrap();
        let (partner, _) = Wallet::generate();
        let mut cfg = Config::load(dir.path());
        cfg.incoming = false;
        cfg.connect.clear();
        let core = Core::start(dir.path(), Network::Regtest, &cfg, || {}).unwrap();
        let hash = sha256(&[8u8; 32]);
        let (my_key, their_key) = (me.public_key(0), partner.public_key(0));
        let hash_hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        let partner_text = wallet::key_to_text(&their_key);

        // The partner made the secret and funds a contract for us that they take back at
        // height 100: our side must come back to us at height 64 at the latest.
        let theirs = Policy::htlc(hash, my_key.clone(), their_key.clone(), 100).unwrap();
        core.import_contract("theirs", &wallet::policy_to_text(&theirs)).unwrap();
        assert!(core.create_htlc("mine", true, &partner_text, &hash_hex, "99").is_err(), "our refund after theirs");
        assert!(core.create_htlc("mine", true, &partner_text, &hash_hex, "70").is_err(), "less than 36 blocks apart");
        core.create_htlc("mine", true, &partner_text, &hash_hex, "60").unwrap();

        // The same check when our side is in the list first.
        let hash2 = sha256(&[9u8; 32]);
        let hash2_hex: String = hash2.iter().map(|b| format!("{b:02x}")).collect();
        core.create_htlc("mine 2", true, &partner_text, &hash2_hex, "99").unwrap();
        let late = Policy::htlc(hash2, my_key.clone(), their_key.clone(), 110).unwrap();
        assert!(core.import_contract("theirs 2", &wallet::policy_to_text(&late)).is_err());
        let fine = Policy::htlc(hash2, my_key.clone(), their_key.clone(), 200).unwrap();
        core.import_contract("theirs 2", &wallet::policy_to_text(&fine)).unwrap();

        // A swap contract that is not for this wallet, or not of the plain shape, is refused.
        let stranger = Policy::htlc(hash, their_key.clone(), vec![3u8; nothings_chain::keys::PUBKEY_BYTES], 100).unwrap();
        assert!(core.import_contract("not mine", &wallet::policy_to_text(&stranger)).is_err());
    }
}
