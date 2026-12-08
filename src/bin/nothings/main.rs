//! `nothings`: the node, its wallet and its miner, all in the terminal.
//!
//! ```text
//! nothings node [--mine] [...]    run the node in the foreground
//! nothings status | peers | stop  ask the running node
//! nothings balance | history      this wallet as the running node sees it
//! nothings send ADDRESS AMOUNT    pay, after showing the fee
//! nothings wallet new | ...       create, restore and inspect the wallet
//! nothings help [COMMAND]         every command and option
//! ```
//!
//! The wallet phrase is read only to sign a payment (and by `wallet phrase`, `key`, `rescan`)
//! and is wiped from memory afterwards; the node and the miner see only public addresses.

#![forbid(unsafe_code)]

mod cli;
mod control;

use cli::{bold, cyan, dim, green, red, yellow};
use nothings_chain::genesis;
use nothings_chain::hash::Hash256;
use nothings_chain::mempool::{FeeSpeed, Mempool, MempoolConfig};
use nothings_chain::miner::Miner;
use nothings_chain::net::node::{Node, NodeConfig};
use nothings_chain::network::Network;
use nothings_chain::params::Params;
use nothings_chain::storage::PersistentChain;
use nothings_chain::vault;
use nothings_chain::wallet::{MAX_ADDRESSES, Wallet};
use std::io::{BufRead, IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Set when the program was opened by a double click: its window closes as soon as the
/// program ends, so it waits for Enter first and the last words stay readable.
static KEEP_OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn wait_for_enter() {
    if KEEP_OPEN.load(std::sync::atomic::Ordering::Relaxed) {
        print!(
            "
{}",
            dim("Press Enter to close this window.")
        );
        std::io::stdout().flush().ok();
        let _ = std::io::stdin().lock().read_line(&mut String::new());
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{} {msg}", red("error:"));
    wait_for_enter();
    std::process::exit(1)
}

pub struct Net {
    pub name: &'static str,
    pub params: Params,
    pub kind: Network,
}

fn network(kind: Network) -> Net {
    Net { name: kind.name(), params: kind.params(), kind }
}

/// The flag to repeat in a suggested command (" --testnet"; nothing on the main network).
pub fn net_flag(net: &Net) -> String {
    if net.kind.flag().is_empty() { String::new() } else { format!(" {}", net.kind.flag()) }
}

/// A folder of its own on Windows and macOS, so the node never shares one with Nothings Core.
fn default_dir() -> PathBuf {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        return env("APPDATA").map(|a| a.join("Nothings Node")).unwrap_or_else(|| die("APPDATA is not set; pass --dir"));
    }
    let home = env("HOME").unwrap_or_else(|| die("HOME is not set; pass --dir"));
    if cfg!(target_os = "macos") { home.join("Library/Application Support/Nothings Node") } else { home.join(".nothings") }
}

fn phrase_path(dir: &Path) -> PathBuf {
    dir.join("wallet.phrase")
}
fn address_path(dir: &Path, net: &str) -> PathBuf {
    dir.join(format!("address.{net}.txt"))
}

/// A new file only this account can open, on disk before it returns.
fn private_file(path: &Path, content: &str) -> std::io::Result<()> {
    nothings_chain::private::write_new(path, content.as_bytes())
}

fn private_dir(path: &Path) {
    nothings_chain::private::create_dir(path).unwrap_or_else(|e| die(&format!("cannot create {}: {e}", path.display())));
}

/// Close the data folder to the other accounts of this computer (on Windows; elsewhere it
/// got its mode when it was made). Says so if the disk does not allow it.
fn restrict_dir(dir: &Path) {
    if let Err(e) = nothings_chain::private::restrict(dir) {
        eprintln!("{} {e}: other accounts on this computer may be able to read the wallet phrase in {}", yellow("warning:"), dir.display());
    }
}

/// Write both public addresses next to the phrase.
fn write_addresses(dir: &Path, w: &Wallet) {
    for kind in Network::ALL {
        let n = network(kind);
        let path = address_path(dir, n.name);
        nothings_chain::private::replace(&path, format!("{}\n", w.address(&n.params)).as_bytes()).unwrap_or_else(|e| die(&format!("cannot write {}: {e}", path.display())));
    }
}

/// The wallet, opened with `password` if its file has one.
pub fn load_wallet(dir: &Path, password: Option<&str>) -> Result<Wallet, String> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(phrase_path(dir)).map_err(|_| format!("no wallet in {}: run `nothings wallet new`", dir.display()))?);
    let phrase = if vault::is_sealed(&text) {
        let pw = password.ok_or("the wallet file has a password; type it when asked (in an interactive terminal)")?;
        vault::open(&text, pw).map_err(|e| e.to_string())?
    } else {
        text
    };
    Ok(Wallet::from_phrase(&phrase).map_err(|e| e.to_string())?.with_addresses(address_count(dir)))
}

/// Whether the wallet file in `dir` has a password.
fn wallet_sealed(dir: &Path) -> bool {
    std::fs::read_to_string(phrase_path(dir)).is_ok_and(|t| vault::is_sealed(&t))
}

/// The wallet password, asked in the terminal, if the file has one.
fn ask_password(dir: &Path) -> Option<zeroize::Zeroizing<String>> {
    if !wallet_sealed(dir) {
        return None;
    }
    if !std::io::stdin().is_terminal() {
        die("the wallet file has a password: run this in an interactive terminal to type it");
    }
    Some(read_password("Wallet password: "))
}

/// The wallet, asking for its password in the terminal when the file has one.
fn open_wallet(dir: &Path) -> Wallet {
    let pw = ask_password(dir);
    load_wallet(dir, pw.as_deref().map(String::as_str)).unwrap_or_else(|e| die(&e))
}

/// A new password typed twice; empty means none. Too short ones are refused.
fn new_password() -> Option<zeroize::Zeroizing<String>> {
    loop {
        let pw = read_password(&format!("New password (at least {} characters; empty for none): ", vault::MIN_PASSWORD_CHARS));
        if pw.is_empty() {
            return None;
        }
        if pw.chars().count() < vault::MIN_PASSWORD_CHARS {
            println!("{}", yellow(&format!("Too short: use at least {} characters.", vault::MIN_PASSWORD_CHARS)));
            continue;
        }
        if *read_password("The same password again: ") != *pw {
            println!("{}", yellow("The two do not match; start again."));
            continue;
        }
        return Some(pw);
    }
}

/// The text of the wallet file: the phrase, sealed with `password` if there is one.
fn wallet_file_text(phrase: &str, password: Option<&str>) -> zeroize::Zeroizing<String> {
    match password {
        Some(pw) => zeroize::Zeroizing::new(vault::seal(phrase, pw).unwrap_or_else(|e| die(&e.to_string()))),
        None => zeroize::Zeroizing::new(format!("{phrase}\n")),
    }
}

/// All addresses in use, one per line, primary first. Public data: the node watches them
/// without ever needing the phrase.
fn address_list_path(dir: &Path, net: &str) -> PathBuf {
    dir.join(format!("addresses.{net}.txt"))
}

fn address_count(dir: &Path) -> u32 {
    std::fs::read_to_string(address_list_path(dir, "mainnet")).map_or(1, |s| s.lines().filter(|l| !l.trim().is_empty()).count() as u32).max(1)
}

/// The locks of every address in use on `net`; just `primary` if there is no list.
pub fn read_locks(dir: &Path, net: &Net, primary: Hash256) -> Vec<Hash256> {
    let mut locks = vec![primary];
    if let Ok(list) = std::fs::read_to_string(address_list_path(dir, net.name)) {
        locks.extend(list.lines().filter_map(|l| nothings_chain::address::decode(&net.params, l.trim()).ok()).filter(|l| *l != primary));
    }
    locks
}

/// Record that addresses `0..count` are in use, on both networks.
fn write_address_list(dir: &Path, w: &Wallet, count: u32) {
    let locks: Vec<Hash256> = (0..count).map(|i| w.lock_at(i)).collect();
    for kind in Network::ALL {
        let n = network(kind);
        let path = address_list_path(dir, n.name);
        let text: String = locks.iter().map(|l| format!("{}\n", nothings_chain::address::encode(&n.params, l))).collect();
        nothings_chain::private::replace(&path, text.as_bytes()).unwrap_or_else(|e| die(&format!("cannot write {}: {e}", path.display())));
    }
}

fn open_chain(dir: &Path, net: &Net) -> PersistentChain {
    let data = dir.join(net.name);
    private_dir(&data);
    let genesis = net.kind.genesis();
    PersistentChain::open(net.params.clone(), &data, &genesis, now()).unwrap_or_else(|e| {
        let hint = match e.to_string() {
            s if s.contains("ocked") => " (is a node already running on this folder? stop it with `nothings stop`)",
            s if s.contains("enesis") => "; or rename that folder to start the chain again (the wallet is outside it)",
            _ => "",
        };
        die(&format!("cannot open the chain in {}: {e}{hint}", data.display()))
    })
}

/// A line typed without leaving it on the screen. On Linux and macOS the terminal stops
/// echoing while it is typed; on Windows a terminal that understands escape codes is wiped,
/// scrollback included, once it is read (the console cannot be told not to echo without
/// system calls this program does not make), and any other is asked to be cleared.
fn read_hidden(prompt: &str) -> zeroize::Zeroizing<String> {
    print!("{prompt}");
    std::io::stdout().flush().ok();
    #[cfg(unix)]
    let silent = std::process::Command::new("stty").arg("-echo").stdin(std::process::Stdio::inherit()).status().is_ok_and(|s| s.success());
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line).ok();
    #[cfg(unix)]
    if silent {
        let _ = std::process::Command::new("stty").arg("echo").stdin(std::process::Stdio::inherit()).status();
        println!();
    }
    #[cfg(not(unix))]
    {
        if cli::understands_escapes() {
            println!("\x1b[2J\x1b[3J\x1b[H{prompt}{}", dim("(hidden)"));
        } else {
            println!("{}", yellow("Clear the window now (type `cls`) so the words do not stay on the screen."));
        }
    }
    line
}

/// A password typed in the terminal: not echoed on Linux and macOS; on Windows the screen is
/// wiped once it is read, as for the recovery words.
fn read_password(prompt: &str) -> zeroize::Zeroizing<String> {
    let line = read_hidden(prompt);
    zeroize::Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
}

fn require_tty(what: &str) {
    if !std::io::stdout().is_terminal() {
        die(&format!("{what} is shown only in an interactive terminal (stdout is not one)"));
    }
}

fn arg_value(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        die(&format!("{name} needs a value (see `nothings help`)"));
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Some(v)
}
fn arg_values(args: &mut Vec<String>, name: &str) -> Vec<String> {
    let mut all = Vec::new();
    while let Some(v) = arg_value(args, name) {
        all.push(v);
    }
    all
}
fn flag(args: &mut Vec<String>, names: &[&str]) -> bool {
    match args.iter().position(|a| names.contains(&a.as_str())) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

fn unexpected(args: &[String], topic: &str) {
    if let Some(a) = args.first() {
        eprintln!("{} unexpected `{a}`\n", red("error:"));
        eprint!("{}", cli::help(Some(topic)));
        std::process::exit(2);
    }
}

fn version() {
    let net = network(Network::Mainnet);
    let genesis = genesis::mainnet().header.hash();
    println!("{} {}", bold("nothings"), cli::VERSION);
    println!("  {}  {}", dim("commit    "), cli::COMMIT.unwrap_or("unknown"));
    println!("  {}  {} {} ({} build)", dim("built for "), std::env::consts::OS, std::env::consts::ARCH, if cfg!(debug_assertions) { "debug" } else { "release" });
    println!("  {}  {}", dim("protocol  "), nothings_chain::net::wire::PROTOCOL_VERSION);
    println!("  {}  ML-DSA-87 + SLH-DSA-SHA2-256s, both must be valid", dim("signatures"));
    println!("  {}  {}…", dim("genesis   "), &block_hex(&genesis)[..16]);
    println!("  {}  {} units per coin, {} nonblocks to spend a mined coin", dim("money     "), nothings_chain::params::COIN, net.params.coinbase_maturity);
}

/// Nonblock hashes most significant byte first, as the explorer and the genesis constant show them.
fn block_hex(h: &Hash256) -> String {
    h.iter().rev().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    cli::init_color(flag(&mut args, &["--no-color"]));
    // --dir, else NOTHINGS_DIR (handy on a server: set it once for the service account).
    let dir = arg_value(&mut args, "--dir").map(PathBuf::from).or_else(|| std::env::var_os("NOTHINGS_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
    // NOTHINGS_REGTEST=1 does the same as --regtest (test containers set it once).
    let regtest = flag(&mut args, &["--regtest"]) || std::env::var("NOTHINGS_REGTEST").is_ok_and(|v| v == "1");
    // NOTHINGS_TESTNET=1 does the same as --testnet.
    let testnet = flag(&mut args, &["--testnet"]) || std::env::var("NOTHINGS_TESTNET").is_ok_and(|v| v == "1");
    let kind = match (regtest, testnet) {
        (true, true) => die("--regtest and --testnet exclude each other"),
        (true, false) => Network::Regtest,
        (false, true) => Network::Testnet,
        (false, false) => Network::Mainnet,
    };
    let want_help = flag(&mut args, &["-h", "--help"]);
    if flag(&mut args, &["-V", "--version"]) {
        return version();
    }
    let cmd = if args.is_empty() { None } else { Some(args.remove(0)) };
    // Opened with no command in a window of its own (a double click on Windows): offer the
    // usual steps instead of printing the help and vanishing.
    if cmd.is_none() && !want_help && cfg!(windows) && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        KEEP_OPEN.store(true, std::sync::atomic::Ordering::Relaxed);
        start_menu(&dir.unwrap_or_else(default_dir), kind);
        wait_for_enter();
        return;
    }
    if want_help || cmd.is_none() {
        print!("{}", cli::help(cmd.as_deref()));
        return;
    }
    let dir = dir.unwrap_or_else(default_dir);
    let net = network(kind);
    match cmd.as_deref().unwrap_or_default() {
        "help" => print!("{}", cli::help(args.first().map(String::as_str))),
        "version" => version(),
        "node" | "run" => node(&dir, kind, args),
        "wallet" => wallet_cmd(&dir, kind, &args),
        "status" => {
            unexpected(&args, "status");
            status(&dir, &net)
        }
        "balance" => {
            unexpected(&args, "balance");
            balance(&dir, &net)
        }
        "peers" => {
            unexpected(&args, "peers");
            peers(&dir, &net)
        }
        "history" => {
            let n = args.first().map_or("20", String::as_str).to_string();
            unexpected(&args[args.len().min(1)..], "history");
            history(&dir, &net, &n)
        }
        "mining" => match args.as_slice() {
            [on] if on == "on" || on == "off" => {
                ask(&dir, &net, &["mining", on]);
                println!("Mining is {}.", if on == "on" { green("on") } else { "off".into() });
            }
            _ => {
                eprint!("{}", cli::help(Some("mining")));
                std::process::exit(2)
            }
        },
        "send" => send(&dir, &net, args),
        "flood" => flood(&dir, &net, &args),
        "stop" => {
            unexpected(&args, "stop");
            ask(&dir, &net, &["stop"]);
            println!("The node is stopping.");
        }
        other => {
            eprintln!("{} unknown command `{other}`\n", red("error:"));
            eprint!("{}", cli::help(None));
            std::process::exit(2)
        }
    }
}

fn read_choice() -> String {
    print!(
        "
{} ",
        bold(">")
    );
    std::io::stdout().flush().ok();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
        return String::new(); // end of input: leave
    }
    line.trim().to_string()
}

/// What a double click opens: create or restore a wallet, then run the node, with or without
/// mining. Every command stays available in a terminal (`nothings help`).
fn start_menu(dir: &Path, kind: Network) {
    let net = network(kind);
    print!("{}", cli::banner(Some(net.name)));
    loop {
        println!();
        row("data", dir.display());
        if !phrase_path(dir).exists() {
            println!(
                "
  There is no wallet in this folder yet. The node needs one: mined coins go to it.
"
            );
            println!("  {}  Create a new wallet", cyan("1"));
            println!("  {}  Restore a wallet from its 24 words", cyan("2"));
            println!("  {}  Show every command", cyan("3"));
            println!("  {}  Close", cyan("Enter"));
            match read_choice().as_str() {
                "1" => wallet_cmd(dir, kind, &["new".to_string()]),
                "2" => wallet_cmd(dir, kind, &["restore".to_string()]),
                "3" => print!("{}", cli::help(None)),
                "" => return,
                other => println!("  {} `{other}`: type a number from the list", yellow("?")),
            }
            continue;
        }
        let address = std::fs::read_to_string(address_path(dir, net.name)).unwrap_or_default();
        row("address", cyan(address.trim()));
        println!();
        println!("  {}  Run the node", cyan("1"));
        println!("  {}  Run the node and mine on the processor", cyan("2"));
        println!("  {}  Run the node and mine on the graphics card", cyan("3"));
        println!("  {}  Show every command", cyan("4"));
        println!("  {}  Close", cyan("Enter"));
        let opts: &[&str] = match read_choice().as_str() {
            "1" => &[],
            "2" => &["--mine"],
            "3" => &["--mine", "--gpu"],
            "4" => {
                print!("{}", cli::help(None));
                continue;
            }
            "" => return,
            other => {
                println!("  {} `{other}`: type a number from the list", yellow("?"));
                continue;
            }
        };
        println!(
            "
  {}",
            dim("While it runs, `nothings status`, `send` and the rest work from another terminal.")
        );
        return node(dir, kind, opts.iter().map(ToString::to_string).collect());
    }
}

/// Ask the running node, or stop with its error.
fn ask(dir: &Path, net: &Net, fields: &[&str]) -> Vec<String> {
    control::call(dir, net, fields).unwrap_or_else(|e| die(&e))
}

fn row(label: &str, value: impl std::fmt::Display) {
    println!("  {}{}  {value}", dim(label), " ".repeat(10usize.saturating_sub(label.chars().count())));
}

fn status(dir: &Path, net: &Net) {
    let s = ask(dir, net, &["status"]);
    let get = |k: &str| control::field(&s, k).unwrap_or("").to_string();
    let num = |k: &str| get(k).parse::<u64>().unwrap_or(0);
    let t = now();
    println!("{} {} {}", bold("nothings node"), get("version"), dim(&format!("on {}", get("network"))));
    row("up", cli::duration(t.saturating_sub(num("started"))));
    let age = t.saturating_sub(num("tip_time"));
    row("height", format!("{}  {}  {}", bold(&num("height").to_string()), dim(&format!("{}…", &get("tip")[..16.min(get("tip").len())])), dim(&format!("{} ago", cli::duration(age)))));
    let (out, inb) = (num("peers_out"), num("peers_in"));
    let blocks = num("peers_blocks_only");
    let blocks = if blocks > 0 { format!(", {blocks} of them nonblocks only") } else { String::new() };
    let peers = format!("{} ({out} out{blocks}, {inb} in)", out + inb);
    row("peers", if out + inb == 0 { yellow(&peers) } else { peers });
    let reach = get("reachable_at");
    row("reachable", if reach == "-" || reach.is_empty() { dim("not known yet (peers report it; needs incoming connections)") } else { reach });
    row("mempool", format!("{} transactions, fee {} coins per kB", num("mempool"), cli::coins(num("fee_per_kb"))));
    if get("mining") == "on" {
        let eta = control::field(&s, "eta").and_then(|e| e.parse::<u64>().ok()).map(|e| format!(", next nonblock in about {}", cli::duration(e))).unwrap_or_default();
        row("mining", format!("{}, {}, {} found, {} stale{eta}", green("on"), cli::hashrate(get("hashrate").parse().unwrap_or(0.0)), num("found"), num("stale")));
    } else {
        row("mining", "off");
    }
    row("balance", format!("{} coins spendable, {} maturing", bold(&cli::coins(num("spendable"))), cli::coins(num("immature"))));
    row("address", cyan(&get("address")));
    if num("unknown_votes") > 50 {
        println!("\n  {} {} of the last 100 nonblocks vote for a rule this version does not know. Update the node.", yellow("!"), num("unknown_votes"));
    }
}

fn balance(dir: &Path, net: &Net) {
    let s = ask(dir, net, &["status"]);
    let num = |k: &str| control::field(&s, k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    row("spendable", bold(&cli::coins(num("spendable"))));
    row("maturing", cli::coins(num("immature")));
    row("addresses", num("addresses"));
}

fn peers(dir: &Path, net: &Net) {
    let rows = ask(dir, net, &["peers"]);
    let fields: Vec<Vec<&str>> = rows.iter().map(|r| r.split('\t').collect()).collect();
    let peers: Vec<_> = fields.iter().filter(|f| f.first() == Some(&"peer")).collect();
    if peers.is_empty() {
        println!("No peers yet. Add one with `nothings node --connect IP:PORT`.");
    } else {
        println!("  {:<46} {:>9}  {}", dim("address"), dim("height"), dim("direction"));
        for f in peers {
            if let [_, addr, height, dir] = f.as_slice() {
                println!("  {addr:<46} {height:>9}  {dir}");
            }
        }
    }
    let bans: Vec<_> = fields.iter().filter(|f| f.first() == Some(&"ban")).collect();
    if !bans.is_empty() {
        println!("\n  {}", yellow("Banned: no connections either way until the time shown (UTC)"));
        for f in bans {
            if let [_, ip, at, until, why] = f.as_slice() {
                println!("  {ip:<22} {why}  {}", dim(&format!("since {}, until {}", cli::clock(at.parse().unwrap_or(0)), cli::datetime(until.parse().unwrap_or(0)))));
            }
        }
    }
}

fn history(dir: &Path, net: &Net, n: &str) {
    let rows = ask(dir, net, &["history", n]);
    if rows.is_empty() {
        println!("No payments in the last nonblocks.");
        return;
    }
    for r in rows {
        let f: Vec<&str> = r.split('\t').collect();
        let [kind, amount, other, memo, height, time, conf, txid] = f.as_slice() else { continue };
        let amount = cli::coins(amount.parse().unwrap_or(0));
        let (sign, what) = match *kind {
            "mined" => (green(&format!("+{amount}")), "mined".to_string()),
            "received" => (green(&format!("+{amount}")), "received".to_string()),
            "sent" => (format!("-{amount}"), format!("to {other}")),
            _ => ("0".into(), "to yourself".to_string()),
        };
        let when = if *height == "0" { yellow("pending") } else { format!("{}  {}", cli::datetime(time.parse().unwrap_or(0)), dim(&format!("{conf} conf"))) };
        println!("  {sign:>14}  {what}  {when}  {}", dim(&txid[..16.min(txid.len())]));
        if !memo.is_empty() {
            println!("  {:>14}  {}", "", dim(&format!("memo: {memo}")));
        }
    }
}

fn send(dir: &Path, net: &Net, mut args: Vec<String>) {
    let memo = arg_value(&mut args, "--memo").unwrap_or_default();
    let speed = arg_value(&mut args, "--fee").unwrap_or_else(|| "normal".into());
    if FeeSpeed::parse(&speed).is_none() {
        die("--fee takes slow, normal, fast or a number of units per 1000 bytes");
    }
    let yes = flag(&mut args, &["--yes", "-y"]);
    let [to, amount] = args.as_slice() else {
        eprint!("{}", cli::help(Some("send")));
        std::process::exit(2)
    };
    if memo.len() > control::MAX_MEMO {
        die(&format!("the memo is longer than {} bytes", control::MAX_MEMO));
    }
    let units = cli::parse_amount(amount).filter(|u| *u > 0).unwrap_or_else(|| die("write the amount in coins, like 1.5 (up to 8 decimals)"));
    let pw = ask_password(dir);
    let pw = pw.as_deref().map(String::as_str);
    let quote = control::call_with_password(dir, net, &["quote", to, amount, &memo, &speed], pw).unwrap_or_else(|e| die(&e));
    let fee: u64 = control::field(&quote, "fee").and_then(|v| v.parse().ok()).unwrap_or_else(|| die("the node gave no fee"));
    let rate = control::field(&quote, "rate").unwrap_or("?").to_string();
    println!("  {}  {}", dim("to     "), cyan(to));
    println!("  {}  {} coins", dim("amount "), bold(&cli::coins(units)));
    println!("  {}  {} coins  {}", dim("fee    "), cli::coins(fee), dim(&format!("({speed}: {rate} units per 1000 bytes)")));
    println!("  {}  {} coins", dim("total  "), bold(&cli::coins(units.saturating_add(fee))));
    if !memo.is_empty() {
        println!("  {}  {memo}  {}", dim("memo   "), dim("(visible to everyone)"));
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            die("not sent: confirm in an interactive terminal, or add --yes");
        }
        print!("\nSend it? Payments cannot be undone. [y/N] ");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).ok();
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            println!("Not sent.");
            return;
        }
    }
    let done = control::call_with_password(dir, net, &["send", to, amount, &memo, &fee.to_string(), &speed], pw).unwrap_or_else(|e| die(&e));
    println!("{} txid {}", green("Sent."), control::field(&done, "txid").unwrap_or("?"));
}

/// Test network only: many small payments at once, to measure what the network carries.
fn flood(dir: &Path, net: &Net, args: &[String]) {
    let [count, targets @ ..] = args else {
        eprint!("{}", cli::help(Some("flood")));
        std::process::exit(2)
    };
    if targets.is_empty() {
        eprint!("{}", cli::help(Some("flood")));
        std::process::exit(2)
    }
    if net.name != "regtest" {
        die("flood runs on the test network only (--regtest)");
    }
    let mut fields = vec!["flood", count.as_str()];
    fields.extend(targets.iter().map(String::as_str));
    let r = ask(dir, net, &fields);
    let get = |k: &str| control::field(&r, k).unwrap_or("0").to_string();
    let secs: f64 = get("secs").parse().unwrap_or(0.0);
    let sent: f64 = get("sent").parse().unwrap_or(0.0);
    println!(
        "Sent {} payments ({} split transactions, {:.1} MB) in {secs:.1} s: {:.0} per second.",
        get("sent"),
        get("splits"),
        get("bytes").parse::<f64>().unwrap_or(0.0) / 1e6,
        if secs > 0.0 { sent / secs } else { 0.0 }
    );
    if let Some(why) = control::field(&r, "refused") {
        println!("{} {why}", yellow("Stopped early:"));
    }
    if let Some(note) = control::field(&r, "note") {
        println!("{note}");
    }
}

fn wallet_cmd(dir: &Path, kind: Network, args: &[String]) {
    let net = network(kind);
    match args.first().map(String::as_str) {
        Some("new") => {
            require_tty("a new recovery phrase");
            if phrase_path(dir).exists() {
                die("a wallet already exists here; refusing to overwrite it");
            }
            private_dir(dir);
            restrict_dir(dir);
            let (w, phrase) = Wallet::generate();
            println!("A password locks the wallet file on this computer; the 24 words still restore it anywhere.");
            let pw = new_password();
            private_file(&phrase_path(dir), &wallet_file_text(&phrase, pw.as_deref().map(String::as_str))).unwrap_or_else(|e| die(&format!("cannot write the phrase file: {e}")));
            write_addresses(dir, &w);
            println!("Your recovery phrase (24 words). Write it on paper. Anyone with it can spend your coins;");
            println!("without it they cannot be recovered. Nothing else is stored anywhere.\n");
            println!("    {}\n", bold(&phrase));
            println!("Your address: {}", cyan(&w.address(&net.params)));
            println!("Phrase file : {} (readable by you only)", phrase_path(dir).display());
        }
        Some("phrase") => {
            require_tty("the recovery phrase");
            let w = open_wallet(dir);
            println!("{}", *w.phrase());
        }
        // Set, change or remove the password on the wallet file.
        Some("password") => {
            require_tty("a password");
            let w = open_wallet(dir);
            let had = wallet_sealed(dir);
            let pw = new_password();
            if pw.is_none() && !had {
                println!("Nothing changed: the wallet file has no password.");
                return;
            }
            let text = wallet_file_text(&w.phrase(), pw.as_deref().map(String::as_str));
            nothings_chain::private::replace(&phrase_path(dir), text.as_bytes()).unwrap_or_else(|e| die(&format!("cannot write the phrase file: {e}")));
            write_addresses(dir, &w);
            println!(
                "{}",
                green(match (had, pw.is_some()) {
                    (_, false) => "The password is removed: the wallet file is plain text again.",
                    (false, true) => "The wallet file is now locked with the password.",
                    (true, true) => "The password is changed.",
                })
            );
            if pw.is_some() {
                println!("Forget the password and only the 24 words can bring the wallet back.");
            }
        }
        Some("address") => {
            let s = std::fs::read_to_string(address_path(dir, net.name)).unwrap_or_else(|_| die(&format!("no wallet in {}: run `nothings wallet new`", dir.display())));
            print!("{s}");
        }
        // Public: what a partner pastes to put this wallet in a shared address or a swap.
        Some("key") => {
            let w = open_wallet(dir);
            println!("{}", w.public_key_text(0));
        }
        Some("restore") => {
            require_tty("restore");
            if phrase_path(dir).exists() {
                die("a wallet already exists here; refusing to overwrite it");
            }
            let line = read_hidden("Type or paste the 24 words: ");
            let w = Wallet::from_phrase(&line).unwrap_or_else(|e| die(&e.to_string()));
            println!("A password locks the wallet file on this computer; the 24 words still restore it anywhere.");
            let pw = new_password();
            private_dir(dir);
            restrict_dir(dir);
            private_file(&phrase_path(dir), &wallet_file_text(&w.phrase(), pw.as_deref().map(String::as_str))).unwrap_or_else(|e| die(&format!("cannot write the phrase file: {e}")));
            write_addresses(dir, &w);
            println!("Restored. Your address: {}", cyan(&w.address(&net.params)));
            println!("If you had made more addresses, run `nothings wallet rescan` after the node has synced.");
        }
        Some("new-address") => {
            let w = open_wallet(dir);
            let count = address_count(dir);
            if count >= MAX_ADDRESSES {
                die("this wallet already uses the largest number of addresses");
            }
            write_address_list(dir, &w, count + 1);
            println!("{}", w.address_at(&net.params, count));
        }
        Some("addresses") => match std::fs::read_to_string(address_list_path(dir, net.name)) {
            Ok(list) => print!("{list}"),
            Err(_) => wallet_cmd(dir, kind, &["address".to_string()]),
        },
        // Find coins on addresses made earlier (after a restore). The node must be stopped.
        Some("rescan") => {
            let range: u32 = args.get(1).map(|v| v.parse().unwrap_or_else(|_| die("rescan takes a number of addresses"))).unwrap_or(100);
            let w = open_wallet(dir);
            let locks: Vec<Hash256> = (0..range.clamp(1, MAX_ADDRESSES)).map(|i| w.lock_at(i)).collect();
            let chain = open_chain(dir, &net);
            let found = chain.chain().utxos_for(&locks).unwrap_or_else(|e| die(&e.to_string()));
            let highest = found.iter().filter_map(|(_, e)| locks.iter().position(|l| *l == e.out.lock)).max().unwrap_or(0) as u32;
            let count = (highest + 1).max(address_count(dir));
            write_address_list(dir, &w, count);
            println!("Looked at {} addresses: {} unspent outputs found, {count} addresses in use.", locks.len(), found.len());
        }
        _ => {
            eprint!("{}", cli::help(Some("wallet")));
            std::process::exit(2)
        }
    }
}

/// Resolves on SIGTERM (a service manager stopping the node); never on other systems.
async fn terminated() {
    #[cfg(unix)]
    {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await
}

fn log(line: &str) {
    println!("{}  {line}", dim(&cli::clock(now())));
}

fn node(dir: &Path, kind: Network, mut args: Vec<String>) {
    let net = Arc::new(network(kind));
    let regtest = kind == Network::Regtest;
    let mine = flag(&mut args, &["--mine"]);
    let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
    let gpu = flag(&mut args, &["--gpu"]);
    // With --gpu the CPU threads default to 0 (the GPU does the work); --threads N adds CPU threads.
    let default_threads = if gpu { 0 } else { cores.saturating_sub(2).max(1) };
    let threads: usize = arg_value(&mut args, "--threads").map(|v| v.parse().unwrap_or_else(|_| die("--threads needs a number"))).unwrap_or(default_threads);
    let control_port: u16 = arg_value(&mut args, "--control-port").map(|v| v.parse().unwrap_or_else(|_| die("--control-port needs a number"))).unwrap_or(0);
    // Like Bitcoin Core, a node accepts peers unless told not to: that is what keeps the
    // network from depending on a few public servers.
    let no_listen = flag(&mut args, &["--no-listen"]);
    let listen: Option<SocketAddr> = match arg_value(&mut args, "--listen") {
        _ if no_listen => None,
        Some(v) => Some(v.parse().unwrap_or_else(|_| die("--listen needs IP:PORT, for example 0.0.0.0:9000"))),
        None => Some(SocketAddr::from(([0, 0, 0, 0], kind.default_port()))),
    };
    let connect: Vec<SocketAddr> = arg_values(&mut args, "--connect").iter().map(|v| v.parse().unwrap_or_else(|_| die("--connect needs IP:PORT"))).collect();
    unexpected(&args, "node");

    // On the test network a node without a wallet makes one, so test nodes start unattended
    // (in containers, say). Its coins are worthless; the words stay in the private file.
    // On the main network a wallet is always made on purpose, in a terminal.
    if regtest && !phrase_path(dir).exists() && !address_path(dir, net.name).exists() {
        private_dir(dir);
        restrict_dir(dir);
        let (w, phrase) = Wallet::generate();
        private_file(&phrase_path(dir), &format!("{}\n", *phrase)).unwrap_or_else(|e| die(&format!("cannot write the phrase file: {e}")));
        write_addresses(dir, &w);
        println!("Made a test-network wallet in {} (regtest coins have no value).", dir.display());
    }
    // A wallet made before this network existed has no address files for it yet.
    if !address_path(dir, net.name).exists()
        && let Ok(w) = load_wallet(dir, None)
    {
        write_addresses(dir, &w);
        write_address_list(dir, &w, address_count(dir));
    }
    let address =
        std::fs::read_to_string(address_path(dir, net.name)).unwrap_or_else(|_| die(&format!("no wallet in {}: run `nothings{} wallet new` first", dir.display(), net_flag(&net)))).trim().to_string();
    let lock = nothings_chain::address::decode(&net.params, &address).unwrap_or_else(|e| die(&format!("bad address file: {e}")));

    if !KEEP_OPEN.load(std::sync::atomic::Ordering::Relaxed) {
        print!("{}", cli::banner(Some(net.name))); // the start menu has shown it already
    }
    println!();
    // Every start: a folder made by an older version, or copied in, is closed too.
    restrict_dir(dir);
    let data = dir.join(net.name);
    let chain = open_chain(dir, &net);
    let pool = Mempool::new(MempoolConfig::for_params(&net.params));
    let mut cfg = NodeConfig { listen, connect: connect.clone(), peers_file: Some(data.join("peers.dat")), user_agent: format!("nothings/{}", cli::VERSION), ..NodeConfig::default() };
    if regtest {
        cfg = cfg.for_test_network();
    }
    // The built-in seeds help a new node find the network; with `--connect` it starts from
    // the given peers instead (and learns the rest from them).
    if connect.is_empty() {
        cfg.dns_seeds = kind.seeds();
    }
    let node = Arc::new(Node::start(cfg, chain, pool).unwrap_or_else(|e| {
        let hint = if listen.is_some() { " (is another node using the port? pick another with --listen 0.0.0.0:PORT, or --no-listen)" } else { "" };
        die(&format!("cannot start the node: {e}{hint}"))
    }));

    let miner = Arc::new(Mutex::new(None::<Miner>));
    let stop = Arc::new(tokio::sync::Notify::new());
    let ctx = control::Ctx { node: node.clone(), net: net.clone(), dir: dir.to_path_buf(), lock, miner: miner.clone(), threads, gpu, started: now(), stop: stop.clone() };
    if mine {
        control::set_mining(&ctx, true);
    }
    let server = control::serve(ctx, control_port).unwrap_or_else(|e| die(&format!("cannot open the control port: {e}")));

    row("data", dir.display());
    row("address", cyan(&address));
    row("listen", listen.map_or_else(|| "no (outbound only)".to_string(), |a| a.to_string()));
    if !connect.is_empty() {
        row("connect", connect.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));
    }
    row("mining", if mine { green(&format!("on, {threads} CPU threads{}", if gpu { " + GPU" } else { "" })) } else { "off (`nothings mining on` or --mine)".into() });
    row("height", node.with_chain(|pc| pc.chain().height()));
    println!("\n  {}\n", dim("Ctrl-C or `nothings stop` stops the node. `nothings status` shows it from another terminal."));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let (mut last_tip, mut last_height) = node.with_chain(|pc| (pc.chain().tip_hash(), pc.chain().height()));
        let mut last_peers = node.peer_count();
        let mut last_beat = now();
        let mut last_ban = node.recent_bans().last().map(|b| (b.ip, b.at, b.why));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = terminated() => break,
                _ = stop.notified() => break,
                _ = tick.tick() => {}
            }
            if let Some(e) = node.fatal_error() {
                log(&red(&format!("the node stopped itself: {e}")));
                break;
            }
            let (tip, height, info) = node.with_chain(|pc| {
                let c = pc.chain();
                let tip = c.tip_hash();
                (tip, c.height(), c.nonblock(&tip).map(|nb| (nb.txs.len(), nb.txs[0].outputs.iter().any(|o| o.lock == lock))))
            });
            if tip != last_tip {
                let (txs, mined) = info.unwrap_or((0, false));
                let mark = if mined { green("  mined by you") } else { String::new() };
                // Several nonblocks within one second (a sync, a fast test network): one line.
                let more = if height > last_height + 1 { dim(&format!(" (+{})", height - last_height)) } else { String::new() };
                log(&format!("nonblock {}{more}  {}  {txs} tx{mark}", bold(&height.to_string()), dim(&format!("{}…", &block_hex(&tip)[..16]))));
                (last_tip, last_height) = (tip, height);
            }
            // Bans since the last one logged (the node keeps the latest 64).
            let bans = node.recent_bans();
            let from = last_ban.and_then(|l| bans.iter().rposition(|b| (b.ip, b.at, b.why) == l)).map_or(0, |i| i + 1);
            for b in &bans[from..] {
                log(&yellow(&format!("banned {} for {}: {}", b.ip, cli::duration(b.until.saturating_sub(b.at)), b.why)));
            }
            if let Some(b) = bans.last() {
                last_ban = Some((b.ip, b.at, b.why));
            }
            let peers = node.peer_count();
            if peers != last_peers {
                log(&format!("peers {last_peers} -> {peers}"));
                last_peers = peers;
            }
            if now().saturating_sub(last_beat) >= 60 {
                last_beat = now();
                let pool = node.with_mempool(|m| m.len());
                let rate = miner.lock().unwrap().as_ref().map(|m| format!("  mining {}", cli::hashrate(m.hashrate()))).unwrap_or_default();
                log(&dim(&format!("height {height}  peers {peers}  mempool {pool}{rate}")));
            }
        }
    });
    log("stopping...");
    server.stop();
    let running = miner.lock().unwrap().take();
    if let Some(m) = running {
        m.stop();
    }
    node.shutdown();
    log("stopped");
}
