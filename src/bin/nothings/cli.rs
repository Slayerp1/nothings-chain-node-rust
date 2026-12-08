//! What the terminal shows: the banner, the help texts, colours, amounts, times and rates.

use nothings_chain::params::COIN;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The commit this binary was built from, when it was built inside a git checkout.
pub const COMMIT: Option<&str> = option_env!("NOTHINGS_COMMIT");

static COLOR: AtomicBool = AtomicBool::new(false);

/// Colours only on an interactive terminal that understands them, and never with `NO_COLOR`
/// or `--no-color`. The classic Windows console shows escape codes as text unless a program
/// switches them on, so on Windows only terminals known to handle them get colours.
pub fn init_color(disabled: bool) {
    let env = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    COLOR.store(understands_escapes() && !disabled && !env("NO_COLOR"), Ordering::Relaxed);
}

/// The output is an interactive terminal that acts on escape codes.
pub fn understands_escapes() -> bool {
    let env = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let capable = if cfg!(windows) { env("WT_SESSION") || env("TERM") || env("ConEmuANSI") || env("TERM_PROGRAM") } else { !std::env::var("TERM").is_ok_and(|t| t == "dumb") };
    std::io::stdout().is_terminal() && capable
}

fn paint(code: &str, s: &str) -> String {
    if COLOR.load(Ordering::Relaxed) { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}
pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

/// "NOTHINGS" in block letters, one glyph per letter, each six rows of equal width.
const GLYPHS: [(char, [&str; 6]); 7] = [
    ('N', ["███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"]),
    ('O', [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "]),
    ('T', ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "]),
    ('H', ["██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"]),
    ('I', ["██╗", "██║", "██║", "██║", "██║", "╚═╝"]),
    ('G', [" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "]),
    ('S', ["███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"]),
];

fn word_rows(word: &str) -> [String; 6] {
    let mut rows: [String; 6] = Default::default();
    for c in word.chars() {
        let (_, g) = GLYPHS.iter().find(|(k, _)| *k == c).expect("a glyph for every letter");
        for (row, part) in rows.iter_mut().zip(g) {
            row.push_str(part);
        }
    }
    rows
}

/// The banner: the name, then what this program is, its version and network.
pub fn banner(network: Option<&str>) -> String {
    let rows = word_rows("NOTHINGS");
    let width = rows[0].chars().count();
    let mut out = String::from("\n");
    // The solid blocks bright, the box lines around them dim, so the lines read as a shadow.
    for row in &rows {
        out.push_str("  ");
        let mut run = String::new();
        let mut solid = true;
        for c in row.chars() {
            let is_solid = c == '█' || c == ' ';
            if is_solid != solid && !run.is_empty() {
                out.push_str(&if solid { bold(&run) } else { dim(&run) });
                run.clear();
            }
            solid = is_solid;
            run.push(c);
        }
        out.push_str(&if solid { bold(&run) } else { dim(&run) });
        out.push('\n');
    }
    let mut tag = format!(" node {VERSION} ");
    if let Some(n) = network {
        tag.push_str(&format!("─ {n} "));
    }
    let tail = " post-quantum proof of work ";
    let fill = width.saturating_sub(tag.chars().count() + tail.chars().count() + 2);
    out.push_str(&format!("  {}{}{}{}{}\n", dim("─"), cyan(&tag), dim(&"─".repeat(fill)), dim(tail), dim("─")));
    out
}

pub fn default_dir_text() -> &'static str {
    if cfg!(windows) {
        "%APPDATA%\\Nothings Node"
    } else if cfg!(target_os = "macos") {
        "~/Library/Application Support/Nothings Node"
    } else {
        "~/.nothings"
    }
}

fn section(title: &str, rows: &[(&str, &str)]) -> String {
    let mut s = format!("{}\n", bold(title));
    for (cmd, what) in rows {
        s.push_str(&format!("  {}{}{}\n", cyan(cmd), " ".repeat(26usize.saturating_sub(cmd.chars().count())), what));
    }
    s.push('\n');
    s
}

pub fn help(topic: Option<&str>) -> String {
    match topic {
        Some("node" | "run") => help_node(),
        Some("wallet") => help_wallet(),
        Some("send") => help_send(),
        Some("history") => format!(
            "{}\n  nothings history [N]\n\nThe last N payments of this wallet (default 20, at most 60), newest first.\nPending ones are marked; a payment counts as settled after a few nonblocks.\n",
            bold("Usage")
        ),
        Some("flood") => format!(
            "{}
  nothings --regtest flood COUNT ADDRESS...

Test network only. The running node sends COUNT payments of 0.001 coin to the addresses
in turn, as fast as it can sign them, and reports the rate. It splits its mature mined
coins first, twenty pieces per transaction. Use it to load a test network.
",
            bold("Usage")
        ),
        Some("mining") => format!(
            "{}\n  nothings mining on|off\n\nStarts or stops the miner of the running node. Use `nothings node --mine` to mine from\nthe start; the threads and the graphics card are chosen there.\n",
            bold("Usage")
        ),
        Some("status" | "balance" | "peers" | "stop" | "version") => help_main(),
        Some(other) => format!("No help for `{other}`.\n\n{}", help_main()),
        None => help_main(),
    }
}

fn help_main() -> String {
    let mut s = banner(None);
    s.push_str(&format!("\n{}\n  nothings [--testnet | --regtest] [--dir DIR] <command> [options]\n\n", bold("Usage")));
    s.push_str(&section(
        "Node",
        &[
            ("node", "Run the node in this terminal; Ctrl-C stops it"),
            ("status", "Height, peers, fee, mining and balance of the running node"),
            ("peers", "Peers the running node is connected to"),
            ("mining on|off", "Start or stop mining on the running node"),
            ("stop", "Stop the running node"),
        ],
    ));
    s.push_str(&section(
        "Wallet",
        &[
            ("wallet new", "Create a wallet and show its 24 words once"),
            ("wallet restore", "Restore a wallet from its 24 words"),
            ("wallet address", "The receiving address"),
            ("wallet addresses", "Every address in use"),
            ("wallet new-address", "One more receiving address"),
            ("wallet key", "The public key a partner needs for a shared address"),
            ("wallet phrase", "Show the 24 words (interactive terminal only)"),
            ("wallet password", "Set, change or remove the password on the wallet file"),
            ("wallet rescan [N]", "After a restore: find coins on the first N addresses"),
            ("balance", "Spendable and maturing coins"),
            ("history [N]", "The last N payments"),
            ("send ADDRESS AMOUNT", "Pay someone; shows the fee and asks first"),
        ],
    ));
    s.push_str(&section("Test networks", &[("flood COUNT ADDRESS...", "Send many small payments at once (--regtest only)")]));
    s.push_str(&section("Other", &[("version", "Version, protocol and signature scheme"), ("help [COMMAND]", "This text, or the options of one command")]));
    s.push_str(&section(
        "Options for every command",
        &[
            ("--testnet", "Use the public test network: coins have no value (or NOTHINGS_TESTNET=1)"),
            ("--regtest", "Use a private test network on this computer (or NOTHINGS_REGTEST=1)"),
            ("--dir DIR", "Data folder (or set NOTHINGS_DIR)"),
            ("--no-color", "Plain text (also NO_COLOR=1)"),
            ("-h, --help", "Help"),
            ("-V, --version", "Version"),
        ],
    ));
    s.push_str(&format!(
        "The data folder defaults to {}. Commands such as `status` and `send` talk to\nthe node running on the same folder; start it first with `nothings node`.\n",
        default_dir_text()
    ));
    s
}

fn help_node() -> String {
    let mut s = format!("{}\n  nothings node [options]\n\n", bold("Usage"));
    s.push_str("Runs the node in the foreground and prints a line for every new nonblock. Stop it with\nCtrl-C, `nothings stop` or a TERM signal; it saves its state before it exits.\n\n");
    s.push_str(&section(
        "Options",
        &[
            ("--mine", "Mine to this wallet's first address"),
            ("--gpu", "Mine on the graphics card (OpenCL); CPU threads default to 0"),
            ("--threads N", "CPU mining threads (default: all cores but two)"),
            ("--listen IP:PORT", "Accept peers here (default 0.0.0.0:9000; testnet 19100, regtest 19000)"),
            ("--no-listen", "Accept no peers, only dial out"),
            ("--connect IP:PORT", "Connect to this peer and skip the built-in seeds; repeat for more"),
            ("--control-port P", "Fixed local port for the commands (default: any free one)"),
        ],
    ));
    s.push_str(&section(
        "Examples",
        &[("nothings node --mine", ""), ("nothings --testnet node --mine", ""), ("nothings node --listen 0.0.0.0:9200", ""), ("nothings --regtest node --mine --threads 2", "")],
    ));
    s.push_str("The commands reach the node through 127.0.0.1 only. Their key is written to\n`control.cookie` in the network folder, readable by you only, and deleted on exit.\n");
    s
}

fn help_wallet() -> String {
    let mut s = format!("{}\n  nothings wallet <new|restore|address|addresses|new-address|key|phrase|password|rescan [N]>\n\n", bold("Usage"));
    s.push_str("The 24 words are the wallet. They are written to `wallet.phrase` in the data folder,\nreadable by you only, and are shown only in an interactive terminal. Anyone with them can\nspend your coins; without them the coins cannot be recovered.\n\n");
    s.push_str("A password (asked by `new` and `restore`, or set later with `password`) locks that file\nwith Argon2id and XChaCha20-Poly1305: a copy of the file is no use without it. Commands that\nsign or show the words then ask for it. Forget it and only the 24 words bring the wallet back.\n\n");
    s.push_str("`rescan` reads the chain database directly, so the node must be stopped for it.\n");
    s
}

fn help_send() -> String {
    let mut s = format!("{}\n  nothings send ADDRESS AMOUNT [--memo TEXT] [--fee SPEED] [--yes]\n\n", bold("Usage"));
    s.push_str("AMOUNT is in coins with up to 8 decimals, for example 1.5. The node prices the payment\nat the current fee rate and shows the total; nothing is sent until you answer y. If the fee\nrises between the question and the answer, the payment is not sent.\n\n");
    s.push_str(&section(
        "Options",
        &[
            ("--memo TEXT", "A note stored with the payment, up to 80 bytes, visible to all"),
            ("--fee SPEED", "slow (about 6 nonblocks), normal (about 2; the default), fast (the next one),"),
            ("", "or a rate in units per 1000 bytes; never below the network's floor"),
            ("--yes", "Do not ask (for scripts); still refuses a higher fee"),
        ],
    ));
    s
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

pub fn hashrate(h: f64) -> String {
    let units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s"];
    let mut v = h.max(0.0);
    let mut i = 0;
    while v >= 1000.0 && i + 1 < units.len() {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 { format!("{v:.0} {}", units[i]) } else { format!("{v:.2} {}", units[i]) }
}

pub fn duration(secs: u64) -> String {
    match secs {
        0..=89 => format!("{secs} s"),
        90..=5399 => format!("{} min", (secs + 30) / 60),
        5400..=129_599 => format!("{:.1} h", secs as f64 / 3600.0),
        _ => format!("{:.1} days", secs as f64 / 86_400.0),
    }
}

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Unix seconds -> "2026-12-07 14:03:09" (UTC).
pub fn datetime(t: u64) -> String {
    let (y, m, d) = civil((t / 86_400) as i64);
    let s = t % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// Unix seconds -> "14:03:09" (UTC).
pub fn clock(t: u64) -> String {
    datetime(t)[11..].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_glyph_row_has_the_same_width() {
        for (c, g) in GLYPHS {
            let w = g[0].chars().count();
            assert!(g.iter().all(|r| r.chars().count() == w), "{c}");
        }
        let rows = word_rows("NOTHINGS");
        assert!(rows.iter().all(|r| r.chars().count() == 66));
    }

    #[test]
    fn amounts_are_exact_integers() {
        assert_eq!(parse_amount("1"), Some(COIN));
        assert_eq!(parse_amount("1.5"), Some(150_000_000));
        assert_eq!(parse_amount("0.00000001"), Some(1));
        assert_eq!(parse_amount(".5"), Some(50_000_000));
        for bad in ["", ".", "-1", "+1", "1e3", "0.000000001", "1,5", "abc", "99999999999999999999"] {
            assert_eq!(parse_amount(bad), None, "{bad:?}");
        }
        assert_eq!(coins(150_000_000), "1.5");
        assert_eq!(coins(5_360_813_009), "53.60813009");
        assert_eq!(coins(0), "0");
    }

    #[test]
    fn dates_and_rates_read_well() {
        assert_eq!(datetime(0), "1970-01-01 00:00:00");
        assert_eq!(datetime(1_796_359_482), "2026-12-04 04:44:42");
        assert_eq!(datetime(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(hashrate(1_234_567.0), "1.23 MH/s");
        assert_eq!(hashrate(950.0), "950 H/s");
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(600), "10 min");
    }
}
