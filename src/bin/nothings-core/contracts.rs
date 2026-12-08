//! Contracts: addresses with spending conditions beyond one key. A shared address (m of n
//! keys), savings that open only after a date or a delay, and a hash-time-locked contract for
//! swaps. Every key in them is a hybrid ML-DSA-87 + SLH-DSA key, like a plain address, so a
//! break of one signature family alone (lattices or hash signatures) opens none of them; the address commits
//! to a tree of its spending ways and a payment reveals only the way it uses.
//!
//! The list lives in `contracts.<network>.txt` next to the wallet, one per line:
//! `name <TAB> nothings-policy1:... [<TAB> secret hex or empty [<TAB> scan=N[,public]]]`.
//! It holds public data apart from an HTLC secret, which on its own opens nothing (the
//! receiver's key is needed too). `scan=N`: the chain below height N was already searched
//! for the secret; `public`: the secret was seen on the chain, so anyone may know it.

use crate::engine::{self, Core, CoreError, Net, my_utxos, parse_amount, reserved};
use nothings_chain::address;
use nothings_chain::hash::{Hash256, sha256};
use nothings_chain::mempool::MempoolConfig;
use nothings_chain::policy::{Branch, LOCKTIME_THRESHOLD, MAX_KEYS, MAX_OLDER, Policy};
use nothings_chain::pst::{Pst, PstError};
use nothings_chain::tx::{Transaction, Unlock};
use nothings_chain::wallet::{self, branch_ready};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Shared,
    Savings,
    Htlc,
}

#[derive(Clone)]
pub struct Contract {
    pub name: String,
    pub policy: Policy,
    /// The secret of a hash lock, when this wallet made it or saw it revealed on the chain.
    pub secret: Option<[u8; 32]>,
    /// For a hash lock whose secret is not known yet: the lowest height not yet searched
    /// for it (a little below, so that a reorganization is searched again).
    pub scan_from: u64,
    /// The secret was seen on the chain or in the pool: it is public, so claiming the
    /// coins with it gives nothing away and is done without asking.
    pub public: bool,
}

impl Contract {
    pub fn kind(&self) -> Kind {
        let b = &self.policy.branches;
        if b.iter().any(|b| b.hashlock.is_some()) {
            Kind::Htlc
        } else if b.iter().any(|b| b.after > 0 || b.older > 0) {
            Kind::Savings
        } else {
            Kind::Shared
        }
    }

    pub fn hashlock(&self) -> Option<Hash256> {
        self.policy.branches.iter().find_map(|b| b.hashlock)
    }
}

/// The parts of a swap contract, if `policy` is exactly what `Policy::htlc` makes: one
/// receiver key with the hash lock and nothing else, one refund key from a height or time
/// on and nothing else.
pub struct Htlc<'a> {
    pub hash: Hash256,
    pub receiver: &'a [u8],
    pub refund: &'a [u8],
    pub timeout: u32,
}

pub fn htlc_parts(policy: &Policy) -> Option<Htlc<'_>> {
    match policy.branches.as_slice() {
        [claim, back]
            if claim.threshold == 1
                && claim.keys.len() == 1
                && claim.after == 0
                && claim.older == 0
                && back.threshold == 1
                && back.keys.len() == 1
                && back.hashlock.is_none()
                && back.after > 0
                && back.older == 0
                && claim.keys[0] != back.keys[0] =>
        {
            Some(Htlc { hash: claim.hashlock?, receiver: &claim.keys[0], refund: &back.keys[0], timeout: back.after })
        }
        _ => None,
    }
}

/// Blocks between the two refund times of a swap, when this wallet does not hold the
/// secret: the partner claims our coins at the last moment, revealing the secret, and we
/// still have this long to claim theirs before they can take them back (≈ 6 hours).
pub const MIN_SWAP_GAP: u64 = 36;

/// A contract's lock height, or the height a time lock is expected at.
fn lock_height(after: u32, height: u64, now: u64, spacing: u64) -> u64 {
    if after < LOCKTIME_THRESHOLD { u64::from(after) } else { height + u64::from(after).saturating_sub(now) / spacing.max(1) }
}

/// The lowest height a contract made by Nothings Core can have been made at: its refund
/// time is at most `MAX_OLDER` blocks after it was made. 0 when that is not known.
fn earliest_height(policy: &Policy) -> u64 {
    policy.branches.iter().filter(|b| b.after > 0 && b.after < LOCKTIME_THRESHOLD).map(|b| u64::from(b.after).saturating_sub(1 + u64::from(MAX_OLDER))).min().unwrap_or(0)
}

fn path(dir: &Path, net: &str) -> PathBuf {
    dir.join(format!("contracts.{net}.txt"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A name as stored: one line, no tabs, at most 40 characters.
fn clean_name(name: &str) -> String {
    let n: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
    n.trim().to_string()
}

pub fn load(dir: &Path, net: &str) -> Vec<Contract> {
    let Ok(text) = std::fs::read_to_string(path(dir, net)) else { return Vec::new() };
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let name = f.next()?.to_string();
            let policy = wallet::policy_from_text(f.next()?)?;
            let secret = f.next().and_then(unhex32).filter(|s| policy.branches.iter().any(|b| b.hashlock == Some(sha256(s))));
            let (mut scan_from, mut public) = (earliest_height(&policy), false);
            for part in f.next().unwrap_or("").split(',') {
                match part.trim() {
                    "public" => public = secret.is_some(),
                    p => {
                        if let Some(n) = p.strip_prefix("scan=").and_then(|n| n.parse().ok()) {
                            scan_from = n;
                        }
                    }
                }
            }
            Some(Contract { name, policy, secret, scan_from, public })
        })
        .collect()
}

pub fn save(dir: &Path, net: &str, list: &[Contract]) -> Result<(), String> {
    let text: String = list
        .iter()
        .map(|c| {
            let secret = c.secret.map(|s| hex(&s)).unwrap_or_default();
            let public = if c.public { ",public" } else { "" };
            format!("{}\t{}\t{secret}\tscan={}{public}\n", c.name, wallet::policy_to_text(&c.policy), c.scan_from)
        })
        .collect();
    let target = path(dir, net);
    nothings_chain::private::replace(&target, text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", target.display()))
}

// ───────────── what the window shows ─────────────

/// One way of spending a contract, in words.
#[derive(Clone)]
pub struct BranchRow {
    pub en: String,
    pub ru: String,
    /// Keys of this wallet in it, and signatures it needs.
    pub mine: usize,
    pub need: u8,
    pub hashlock: bool,
    /// Value of the coins this way can spend in the next nonblock.
    pub ready: u64,
}

#[derive(Clone)]
pub struct ContractRow {
    pub name: String,
    pub kind: Kind,
    pub address: String,
    pub balance: u64,
    /// Value already being spent by a waiting transaction.
    pub pending: u64,
    pub branches: Vec<BranchRow>,
    pub text: String,
    pub hash: Option<String>,
    pub secret: Option<String>,
}

/// A rough length of time: "≈ 3.5 days", "≈ 2.0 hours", "≈ 50 min".
pub fn approx(secs: u64, ru: bool) -> String {
    let (n, unit_en, unit_ru) = if secs >= 86_400 {
        (secs as f64 / 86_400.0, "days", "дн.")
    } else if secs >= 3_600 {
        (secs as f64 / 3_600.0, "hours", "ч.")
    } else {
        return if ru { format!("≈ {} мин.", secs.div_ceil(60)) } else { format!("≈ {} min", secs.div_ceil(60)) };
    };
    if ru { format!("≈ {n:.1} {unit_ru}") } else { format!("≈ {n:.1} {unit_en}") }
}

/// A way of spending in words. `next_height`: of the next nonblock, for how long is left.
pub fn describe(b: &Branch, net: &Net, mine: usize, next_height: u64) -> (String, String) {
    let n = b.keys.len();
    let (mut en, mut ru) = if n == 1 {
        (if mine > 0 { "your key".to_string() } else { "their key".to_string() }, if mine > 0 { "ваш ключ".to_string() } else { "ключ партнёра".to_string() })
    } else {
        (format!("{} of {n} keys (you hold {mine})", b.threshold), format!("{} из {n} ключей (у вас {mine})", b.threshold))
    };
    if b.hashlock.is_some() {
        en.push_str(" + the secret");
        ru.push_str(" + секрет");
    }
    if b.after > 0 {
        if b.after < LOCKTIME_THRESHOLD {
            en.push_str(&format!(" · from height {}", b.after));
            ru.push_str(&format!(" · с высоты {}", b.after));
            let left = u64::from(b.after).saturating_sub(next_height);
            if left > 0 {
                let secs = left * net.params.target_spacing_secs;
                en.push_str(&format!(" (in {left} blocks, {})", approx(secs, false)));
                ru.push_str(&format!(" (через {left} блоков, {})", approx(secs, true)));
            }
        } else {
            let t = engine::time_text(u64::from(b.after));
            en.push_str(&format!(" · from {t} UTC"));
            ru.push_str(&format!(" · с {t} UTC"));
            let left = u64::from(b.after).saturating_sub(engine::now());
            if left > 0 {
                en.push_str(&format!(" (in {})", approx(left, false)));
                ru.push_str(&format!(" (через {})", approx(left, true)));
            }
        }
    }
    if b.older > 0 {
        let secs = u64::from(b.older) * net.params.target_spacing_secs;
        en.push_str(&format!(" · {} blocks after a coin arrives ({})", b.older, approx(secs, false)));
        ru.push_str(&format!(" · через {} блоков после прихода монеты ({})", b.older, approx(secs, true)));
    }
    (en, ru)
}

/// Rows for the window, given the coins of every contract (by lock).
#[allow(clippy::too_many_arguments)]
pub fn rows(
    list: &[Contract],
    net: &Net,
    my_key: Option<&[u8]>,
    utxos: &[(nothings_chain::tx::OutPoint, nothings_chain::chain::UtxoEntry)],
    held: &HashSet<nothings_chain::tx::OutPoint>,
    next_height: u64,
    mtp: u64,
) -> Vec<ContractRow> {
    list.iter()
        .map(|c| {
            let lock = c.policy.lock();
            let own: Vec<_> = utxos.iter().filter(|(_, e)| e.out.lock == lock).collect();
            let branches = c
                .policy
                .branches
                .iter()
                .map(|b| {
                    let mine = my_key.map_or(0, |k| b.keys.iter().filter(|x| x.as_slice() == k).count());
                    let (en, ru) = describe(b, net, mine, next_height);
                    let ready = own.iter().filter(|(op, e)| !held.contains(op) && branch_ready(b, e.height, next_height, mtp)).map(|(_, e)| e.out.value).sum();
                    BranchRow { en, ru, mine, need: b.threshold, hashlock: b.hashlock.is_some(), ready }
                })
                .collect();
            ContractRow {
                name: c.name.clone(),
                kind: c.kind(),
                address: address::encode(&net.params, &lock),
                balance: own.iter().map(|(_, e)| e.out.value).sum(),
                pending: own.iter().filter(|(op, _)| held.contains(op)).map(|(_, e)| e.out.value).sum(),
                branches,
                text: wallet::policy_to_text(&c.policy),
                hash: c.hashlock().map(|h| hex(&h)),
                secret: c.secret.map(|s| hex(&s)),
            }
        })
        .collect()
}

/// Secrets revealed by hash-lock spends in `txs`, by their hash.
pub fn revealed<'a>(txs: impl IntoIterator<Item = &'a Transaction>) -> HashMap<Hash256, [u8; 32]> {
    let mut out = HashMap::new();
    for tx in txs {
        for i in &tx.inputs {
            if let Unlock::Policy(p) = &i.unlock
                && let (Some(h), Some(pre)) = (p.branch.hashlock, p.preimage)
                && sha256(&pre) == h
            {
                out.insert(h, pre);
            }
        }
    }
    out
}

// ───────────── a payment being signed ─────────────

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Payee {
    /// Back to the contract it spends from.
    Change,
    /// One of this wallet's addresses.
    Mine,
    /// Another contract this wallet watches.
    Contract(String),
    Other,
}

/// A partially signed payment as the window shows it.
#[derive(Clone)]
pub struct PstView {
    pub pst: Pst,
    pub text: String,
    /// Contract the coins come from, if this wallet watches it.
    pub from: Option<String>,
    /// The address or contract whose coins this wallet would sign (`None`: several).
    pub from_lock: Option<Hash256>,
    /// Every coin it spends: address, amount, and whose it is (`Payee::Change` marks the
    /// contract the payment comes from).
    pub inputs: Vec<(String, u64, Payee)>,
    /// What the coins of `from_lock` add up to.
    pub spent_from: u64,
    /// Why this wallet will not sign it, if it will not.
    pub refusal: Option<(&'static str, &'static str)>,
    pub outputs: Vec<(String, u64, Payee)>,
    pub fee: u64,
    pub missing: usize,
    /// Every coin it spends is unspent on this node's chain with the stated amount.
    pub on_chain: bool,
    pub memo: String,
}

impl Core {
    /// This wallet's public key for shared addresses (that of address #0).
    pub fn my_key(&self) -> Result<Vec<u8>, CoreError> {
        let mut k = self.my_key.lock().unwrap();
        if k.is_none() {
            let w = engine::load_wallet(&self.dir).map_err(CoreError::Io)?;
            *k = Some(w.public_key(0));
        }
        Ok(k.clone().expect("set above"))
    }

    pub fn my_key_text(&self) -> Result<String, CoreError> {
        self.my_key().map(|k| wallet::key_to_text(&k))
    }

    pub fn contracts(&self) -> Vec<Contract> {
        self.contracts.lock().unwrap().clone()
    }

    fn add(&self, name: &str, policy: Policy, secret: Option<[u8; 32]>, scan_from: u64) -> Result<String, CoreError> {
        let mut list = self.contracts.lock().unwrap();
        let lock = policy.lock();
        if list.iter().any(|c| c.policy.lock() == lock) {
            return Err(CoreError::Contract("already in the list", "уже в списке"));
        }
        let mut name = clean_name(name);
        if name.is_empty() {
            name = format!("#{}", list.len() + 1);
        }
        list.push(Contract { name, policy, secret, scan_from, public: false });
        save(&self.dir, self.net.name, &list).map_err(CoreError::Io)?;
        self.contracts_changed();
        Ok(address::encode(&self.net.params, &lock))
    }

    pub fn remove_contract(&self, address: &str) -> Result<(), CoreError> {
        let mut list = self.contracts.lock().unwrap();
        list.retain(|c| address::encode(&self.net.params, &c.policy.lock()) != address);
        save(&self.dir, self.net.name, &list).map_err(CoreError::Io)?;
        self.contracts_changed();
        Ok(())
    }

    pub fn rename_contract(&self, address: &str, name: &str) -> Result<(), CoreError> {
        let mut list = self.contracts.lock().unwrap();
        let name = clean_name(name);
        if name.is_empty() {
            return Ok(());
        }
        for c in list.iter_mut().filter(|c| address::encode(&self.net.params, &c.policy.lock()) == address) {
            c.name = name.clone();
        }
        save(&self.dir, self.net.name, &list).map_err(CoreError::Io)?;
        self.contracts_changed();
        Ok(())
    }

    /// Watch a contract someone else made, from its text.
    pub fn import_contract(&self, name: &str, text: &str) -> Result<String, CoreError> {
        let policy = wallet::policy_from_text(text.trim()).ok_or(CoreError::Contract("not a contract text, or damaged in copying", "это не текст контракта, или он повреждён при копировании"))?;
        if policy.branches.iter().any(|b| b.hashlock.is_some()) {
            self.check_swap(&policy)?;
        }
        let scan_from = earliest_height(&policy);
        self.add(name, policy, None, scan_from)
    }

    /// A swap contract to watch must be the plain two-way contract Nothings Core makes,
    /// with this wallet's key on one side, and must give this wallet time to claim.
    fn check_swap(&self, policy: &Policy) -> Result<(), CoreError> {
        let me = self.my_key()?;
        let h = htlc_parts(policy).ok_or(CoreError::Contract(
            "a swap contract here is one key with the secret, or the other key after a time; this one has other conditions. Do not fund or rely on it",
            "контракт обмена здесь — один ключ с секретом или другой ключ после срока; в этом другие условия. Не пополняйте его и не полагайтесь на него",
        ))?;
        if h.receiver != me.as_slice() && h.refund != me.as_slice() {
            return Err(CoreError::Contract("your key is not in this swap contract", "вашего ключа нет в этом контракте обмена"));
        }
        let (receive, pay) = if h.receiver == me.as_slice() { (Some(h.timeout), None) } else { (None, Some(h.timeout)) };
        self.check_swap_times(h.hash, receive, pay)
    }

    /// With the other contract of the same swap already in the list (same hash), and the
    /// secret not made by this wallet: our refund must come well before theirs. Otherwise
    /// the partner waits until our refund time is near, claims our coins with the secret,
    /// and takes theirs back before we can use it.
    fn check_swap_times(&self, hash: Hash256, receive: Option<u32>, pay: Option<u32>) -> Result<(), CoreError> {
        let list = self.contracts();
        let same: Vec<&Contract> = list.iter().filter(|c| c.hashlock() == Some(hash)).collect();
        if same.iter().any(|c| c.secret.is_some() && !c.public) {
            return Ok(()); // this wallet made the secret: it claims first
        }
        let me = self.my_key()?;
        let (height, now) = (self.node.with_chain(|pc| pc.chain().height()), engine::now());
        let spacing = self.net.params.target_spacing_secs;
        for c in same {
            let Some(other) = htlc_parts(&c.policy) else { continue };
            let (r, p) = match (receive, pay) {
                (Some(r), None) if other.refund == me.as_slice() => (r, other.timeout),
                (None, Some(p)) if other.receiver == me.as_slice() => (other.timeout, p),
                _ => continue,
            };
            if lock_height(p, height, now, spacing) + MIN_SWAP_GAP > lock_height(r, height, now, spacing) {
                return Err(CoreError::Contract(
                    "the refund time of your side must come at least 36 blocks (≈ 6 hours) before the partner's, or the partner could take both sides. Make your timeout shorter, or ask the partner for a longer one",
                    "срок возврата вашей стороны должен наступать минимум на 36 блоков (≈ 6 часов) раньше, чем у партнёра, иначе партнёр сможет забрать обе стороны. Сделайте свой срок короче или попросите партнёра сделать свой длиннее",
                ));
            }
        }
        Ok(())
    }

    /// A shared address: `need` signatures of the pasted keys (and this wallet's, if `with_me`).
    pub fn create_shared(&self, name: &str, need: &str, keys_text: &str, with_me: bool) -> Result<String, CoreError> {
        let mut keys = parse_keys(keys_text)?;
        if with_me {
            let me = self.my_key()?;
            if !keys.contains(&me) {
                keys.push(me);
            }
        }
        if keys.len() < 2 {
            return Err(CoreError::Contract("a shared address needs at least two keys", "для общего адреса нужно минимум два ключа"));
        }
        if keys.len() > MAX_KEYS {
            return Err(CoreError::Contract("at most 15 keys", "не больше 15 ключей"));
        }
        let need: u8 = need
            .trim()
            .parse()
            .ok()
            .filter(|n| *n >= 1 && usize::from(*n) <= keys.len())
            .ok_or(CoreError::Contract("signatures needed: a number from 1 to the number of keys", "нужно подписей: число от 1 до числа ключей"))?;
        let policy = Policy::new(vec![Branch::multisig(need, keys)]).map_err(|_| CoreError::Contract("these keys do not make a valid contract", "из этих ключей не получается контракт"))?;
        self.add(name, policy, None, 0)
    }

    /// Savings only this wallet can spend, and only from `until` on.
    pub fn create_savings(&self, name: &str, until: SavingsLock) -> Result<String, CoreError> {
        let me = self.my_key()?;
        let height = self.node.with_chain(|pc| pc.chain().height());
        let branch = match until {
            SavingsLock::Blocks(n) => {
                if n == 0 || n > MAX_OLDER {
                    return Err(CoreError::Contract("delay: from 1 to 105120 blocks", "задержка: от 1 до 105120 блоков"));
                }
                Branch::single(me).with_older(n)
            }
            SavingsLock::Height(h) => {
                if u64::from(h) <= height + 1 || h >= LOCKTIME_THRESHOLD {
                    return Err(CoreError::Contract("height: a future block height", "высота: номер будущего блока"));
                }
                Branch::single(me).with_after(h)
            }
            SavingsLock::Time(t) => {
                if u64::from(t) <= engine::now() {
                    return Err(CoreError::Contract("date: a day in the future", "дата: день в будущем"));
                }
                Branch::single(me).with_after(t)
            }
        };
        let policy = Policy::new(vec![branch]).map_err(|_| CoreError::Contract("not a valid lock", "неверная блокировка"))?;
        self.add(name, policy, None, 0)
    }

    /// A hash-time-locked contract with a partner. `paying`: this wallet funds it and takes it
    /// back after `blocks`; otherwise the partner does and this wallet claims with the secret.
    /// With no `hash_hex`, a new secret is made here.
    pub fn create_htlc(&self, name: &str, paying: bool, partner: &str, hash_hex: &str, blocks: &str) -> Result<String, CoreError> {
        let me = self.my_key()?;
        let partner = parse_keys(partner)?.into_iter().next().ok_or(CoreError::Contract("paste the partner's key", "вставьте ключ партнёра"))?;
        if partner == me {
            return Err(CoreError::Contract("the partner's key is your own", "ключ партнёра совпадает с вашим"));
        }
        let blocks: u32 = blocks.trim().parse().ok().filter(|b| (1..=MAX_OLDER).contains(b)).ok_or(CoreError::Contract("timeout: from 1 to 105120 blocks", "срок: от 1 до 105120 блоков"))?;
        let (hash, secret) = if hash_hex.trim().is_empty() {
            let mut s = [0u8; 32];
            getrandom::fill(&mut s).map_err(|e| CoreError::Io(e.to_string()))?;
            (sha256(&s), Some(s))
        } else {
            (unhex32(hash_hex).ok_or(CoreError::Contract("hash: 64 hex characters", "хеш: 64 шестнадцатеричных символа"))?, None)
        };
        let height = self.node.with_chain(|pc| pc.chain().height());
        let timeout = u32::try_from(height + 1 + u64::from(blocks)).map_err(|_| CoreError::Contract("timeout too far", "слишком далёкий срок"))?;
        if secret.is_none() {
            let (receive, pay) = if paying { (None, Some(timeout)) } else { (Some(timeout), None) };
            self.check_swap_times(hash, receive, pay)?;
        }
        let (receiver, refund) = if paying { (partner, me) } else { (me, partner) };
        let policy = Policy::htlc(hash, receiver, refund, timeout).map_err(|_| CoreError::Contract("not a valid contract", "неверный контракт"))?;
        self.add(name, policy, secret, height)
    }

    /// Lay out and sign (with this wallet's key, where it belongs) a payment from a contract.
    pub fn contract_send(&self, contract: &str, branch: usize, to: &str, amount: &str, secret: &str, memo: &str) -> Result<PstView, CoreError> {
        let c = self.contracts().into_iter().find(|c| address::encode(&self.net.params, &c.policy.lock()) == contract).ok_or(CoreError::Contract("no such contract", "нет такого контракта"))?;
        let to = address::decode(&self.net.params, to.trim()).map_err(CoreError::Address)?;
        let amount = parse_amount(amount).ok_or(CoreError::Amount)?;
        let b = c.policy.branches.get(branch).ok_or(CoreError::Wallet(nothings_chain::wallet::WalletError::NoSuchBranch))?;
        let preimage = match b.hashlock {
            None => None,
            Some(_) if !secret.trim().is_empty() => Some(unhex32(secret).ok_or(CoreError::Contract("secret: 64 hex characters", "секрет: 64 шестнадцатеричных символа"))?),
            Some(_) => c.secret,
        };
        let lock = c.policy.lock();
        let utxos = my_utxos(&self.node, &[lock]);
        let held = reserved(&self.node, &utxos);
        let (height, mtp) = self.node.with_chain(|pc| {
            let ch = pc.chain();
            (ch.height(), ch.median_time_past(&ch.tip_hash()).unwrap_or(0))
        });
        let rate = self.node.with_mempool(|m| m.estimate_fee_rate(1));
        let dust = MempoolConfig::for_params(&self.net.params).dust_limit;
        let mut pst = wallet::policy_send(&self.net.params, &c.policy, branch, preimage, &utxos, &held, height + 1, mtp, to, amount, rate, dust, memo.as_bytes()).map_err(CoreError::Wallet)?;
        let w = engine::load_wallet(&self.dir).map_err(CoreError::Io)?;
        w.sign_pst_from(&mut pst, &self.net.params, &lock);
        Ok(self.view(pst))
    }

    /// Read a payment someone passed on. Refused if a signature in it is bad or it states a
    /// coin amount the chain contradicts (the fee shown would be a lie).
    pub fn open_pst(&self, text: &str) -> Result<PstView, CoreError> {
        let pst = Pst::from_text(text).map_err(CoreError::Pst)?;
        if !pst.signatures_valid(self.net.params.chain_id) {
            return Err(CoreError::Pst(PstError::BadSignature));
        }
        let lies =
            self.node.with_chain(|pc| pst.tx.inputs.iter().zip(&pst.amounts).any(|(i, a)| pc.chain().utxo(&i.prevout).is_some_and(|e| e.out.value != *a || Some(e.out.lock) != i.claimed_lock())));
        if lies {
            return Err(CoreError::Contract("it states coin amounts the chain contradicts; do not sign it", "суммы монет в нём не совпадают с цепочкой; не подписывайте его"));
        }
        Ok(self.view(pst))
    }

    /// Add this wallet's signatures. Returns the new view and how many were added.
    ///
    /// Only the coins of the one contract the payment comes from are signed. A partner who
    /// prepared it could have added coins from this wallet's own addresses, or from another
    /// contract it can spend alone (a savings contract whose time has come): signing those
    /// would hand them over without the user ever seeing them. Such a payment is refused.
    pub fn sign(&self, v: &PstView) -> Result<(PstView, usize), CoreError> {
        let view = self.view(v.pst.clone());
        if let Some((en, ru)) = view.refusal {
            return Err(CoreError::Contract(en, ru));
        }
        let Some(lock) = view.from_lock else { return Ok((view, 0)) };
        let mut pst = view.pst;
        let w = engine::load_wallet(&self.dir).map_err(CoreError::Io)?;
        let added = w.sign_pst_from(&mut pst, &self.net.params, &lock);
        Ok((self.view(pst), added))
    }

    /// Combine with a copy signed by someone else.
    pub fn merge(&self, v: &PstView, other: &str) -> Result<PstView, CoreError> {
        let theirs = self.open_pst(other)?;
        let mut pst = v.pst.clone();
        pst.merge(&theirs.pst, self.net.params.chain_id).map_err(CoreError::Pst)?;
        Ok(self.view(pst))
    }

    pub fn broadcast(&self, v: &PstView) -> Result<String, CoreError> {
        let tx = v.pst.finish(self.net.params.chain_id).map_err(CoreError::Pst)?;
        self.submit(tx)
    }

    fn view(&self, pst: Pst) -> PstView {
        let list = self.contracts();
        let named = |lock: &Hash256| list.iter().find(|c| c.policy.lock() == *lock).map(|c| c.name.clone());
        let mine: HashSet<Hash256> = self.locks().into_iter().collect();
        // Which of the coins this wallet could sign, by address or contract.
        let signable = engine::load_wallet(&self.dir).map(|w| w.signable_locks(&pst)).unwrap_or_default();
        let (from_lock, refusal) = match signable.as_slice() {
            [] => (pst.tx.inputs.first().and_then(|i| i.claimed_lock()), None),
            [one] if named(one).is_some() => (Some(*one), None),
            [one] => (
                Some(*one),
                Some((
                    "it spends coins from your own wallet, not from a contract. Nothings Core does not sign such a payment for someone else; do not sign it",
                    "он тратит монеты вашего собственного кошелька, а не контракта. Nothings Core не подписывает такой платёж за другого; не подписывайте его",
                )),
            ),
            _ => (
                None,
                Some((
                    "it spends coins from more than one of your addresses or contracts. A payment to sign must come from one contract; do not sign it",
                    "он тратит монеты сразу с нескольких ваших адресов или контрактов. Подписывать можно платёж только из одного контракта; не подписывайте его",
                )),
            ),
        };
        let inputs = pst
            .tx
            .inputs
            .iter()
            .zip(&pst.amounts)
            .map(|(i, a)| {
                let lock = i.claimed_lock().unwrap_or([0; 32]);
                let who = if Some(lock) == from_lock {
                    Payee::Change
                } else if mine.contains(&lock) {
                    Payee::Mine
                } else if let Some(n) = named(&lock) {
                    Payee::Contract(n)
                } else {
                    Payee::Other
                };
                (address::encode(&self.net.params, &lock), *a, who)
            })
            .collect();
        let spent_from = pst.tx.inputs.iter().zip(&pst.amounts).filter(|(i, _)| i.claimed_lock().is_some() && i.claimed_lock() == from_lock).fold(0u64, |s, (_, a)| s.saturating_add(*a));
        let outputs = pst
            .tx
            .outputs
            .iter()
            .map(|o| {
                let who = if Some(o.lock) == from_lock {
                    Payee::Change
                } else if mine.contains(&o.lock) {
                    Payee::Mine
                } else if let Some(n) = named(&o.lock) {
                    Payee::Contract(n)
                } else {
                    Payee::Other
                };
                (address::encode(&self.net.params, &o.lock), o.value, who)
            })
            .collect();
        let on_chain = self.node.with_chain(|pc| pst.tx.inputs.iter().zip(&pst.amounts).all(|(i, a)| pc.chain().utxo(&i.prevout).is_some_and(|e| e.out.value == *a)));
        let memo = nothings_chain::tx::memo_text(&pst.tx.memo).unwrap_or_default();
        PstView { text: pst.to_text(), from: from_lock.as_ref().and_then(named), from_lock, inputs, spent_from, refusal, outputs, fee: pst.fee(), missing: pst.missing(), on_chain, memo, pst }
    }
}

#[derive(Clone, Copy)]
pub enum SavingsLock {
    Blocks(u32),
    Height(u32),
    Time(u32),
}

/// Every `nothings-key1:` key in `text`, in order, without repeats. Line breaks a chat or
/// mail program put inside a key are fine.
pub fn parse_keys(text: &str) -> Result<Vec<Vec<u8>>, CoreError> {
    const P: &str = "nothings-key1:";
    let mut keys = Vec::new();
    let parts: Vec<&str> = text.split(P).collect();
    if parts.first().is_some_and(|p| !p.trim().is_empty()) {
        return Err(CoreError::Contract("keys start with nothings-key1:", "ключи начинаются с nothings-key1:"));
    }
    for part in parts.iter().skip(1) {
        let k = wallet::key_from_text(&format!("{P}{}", part.trim())).ok_or(CoreError::Contract("a key is damaged (copy it again whole)", "ключ повреждён (скопируйте его заново целиком)"))?;
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    Ok(keys)
}

/// `YYYY-MM-DD` (UTC midnight) as a Unix time.
pub fn parse_date(s: &str) -> Option<u32> {
    let mut f = s.trim().split('-');
    let (y, m, d): (i64, i64, i64) = (f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?.parse().ok()?);
    if f.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(2000..=2105).contains(&y) {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = days * 86_400;
    u32::try_from(t).ok().filter(|t| *t >= LOCKTIME_THRESHOLD)
}

pub fn payee_text(p: &Payee, ru: bool) -> String {
    match (p, ru) {
        (Payee::Change, false) => "change, back to the contract".into(),
        (Payee::Change, true) => "сдача, обратно в контракт".into(),
        (Payee::Mine, false) => "your wallet".into(),
        (Payee::Mine, true) => "ваш кошелёк".into(),
        (Payee::Contract(n), false) => format!("contract «{n}»"),
        (Payee::Contract(n), true) => format!("контракт «{n}»"),
        (Payee::Other, false) => "someone else".into(),
        (Payee::Other, true) => "другой получатель".into(),
    }
}

/// Total leaving the contract: its coins spent, less what comes back to it.
pub fn leaving(v: &PstView) -> u64 {
    let back = v.outputs.iter().filter(|o| o.2 == Payee::Change).fold(0u64, |s, o| s.saturating_add(o.1));
    v.spent_from.saturating_sub(back)
}

pub fn source_text(p: &Payee, ru: bool) -> String {
    match (p, ru) {
        (Payee::Change, false) => "this contract".into(),
        (Payee::Change, true) => "этот контракт".into(),
        (Payee::Mine, false) => "YOUR WALLET".into(),
        (Payee::Mine, true) => "ВАШ КОШЕЛЁК".into(),
        (Payee::Contract(n), false) => format!("your contract «{n}»"),
        (Payee::Contract(n), true) => format!("ваш контракт «{n}»"),
        (Payee::Other, false) => "someone else".into(),
        (Payee::Other, true) => "чужие монеты".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_parse_to_utc_midnight() {
        assert_eq!(parse_date("2027-01-01"), Some(1_798_761_600));
        assert_eq!(engine::time_text(u64::from(parse_date("2030-06-15").unwrap())), "2030-06-15 00:00");
        assert_eq!(parse_date("2027-13-01"), None);
        assert_eq!(parse_date("1990-01-01"), None, "before the time threshold");
        assert_eq!(parse_date("tomorrow"), None);
    }

    #[test]
    fn keys_are_found_in_pasted_text() {
        let a = wallet::key_to_text(&vec![1u8; nothings_chain::keys::PUBKEY_BYTES]);
        let b = wallet::key_to_text(&vec![2u8; nothings_chain::keys::PUBKEY_BYTES]);
        let broken = format!("{}\n{}", &b[..60], &b[60..]);
        let keys = parse_keys(&format!("  {a}\n\n{broken}\n{a}\n")).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(parse_keys("hello").is_err());
        assert!(parse_keys(&a[..a.len() - 3]).is_err());
        assert_eq!(parse_keys("").unwrap().len(), 0);
    }

    #[test]
    fn contracts_survive_a_restart_with_their_secret() {
        let dir = tempfile::tempdir().unwrap();
        let s = [9u8; 32];
        let p = Policy::htlc(sha256(&s), vec![1; nothings_chain::keys::PUBKEY_BYTES], vec![2; nothings_chain::keys::PUBKEY_BYTES], 100).unwrap();
        let list = vec![
            Contract { name: "swap".into(), policy: p.clone(), secret: Some(s), scan_from: 0, public: true },
            Contract { name: "x".into(), policy: p.clone(), secret: None, scan_from: 77, public: false },
        ];
        save(dir.path(), "regtest", &list).unwrap();
        save(dir.path(), "regtest", &list).unwrap();
        let back = load(dir.path(), "regtest");
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].name.as_str(), back[0].secret, back[0].kind()), ("swap", Some(s), Kind::Htlc));
        assert!(back[0].public);
        assert_eq!((back[1].secret, back[1].scan_from, back[1].public), (None, 77, false));
        assert_eq!(clean_name("a\tb\nc"), "abc");
        // A file from before these fields: the search starts where the contract could have
        // been made, and a secret in it is not taken as public.
        let old = format!("old\t{}\t{}\n", wallet::policy_to_text(&p), hex(&s));
        std::fs::write(path(dir.path(), "regtest"), old).unwrap();
        let back = load(dir.path(), "regtest");
        assert_eq!((back[0].secret, back[0].scan_from, back[0].public), (Some(s), 0, false));
    }

    #[test]
    fn only_the_plain_swap_shape_counts_as_a_swap() {
        let (a, b) = (vec![1u8; nothings_chain::keys::PUBKEY_BYTES], vec![2u8; nothings_chain::keys::PUBKEY_BYTES]);
        let h = sha256(&[3u8; 32]);
        let p = Policy::htlc(h, a.clone(), b.clone(), 500).unwrap();
        let parts = htlc_parts(&p).unwrap();
        assert_eq!((parts.hash, parts.receiver, parts.refund, parts.timeout), (h, a.as_slice(), b.as_slice(), 500));
        // The refund side also wants the secret: not a swap a receiver can rely on.
        let odd = Policy::new(vec![Branch::single(a.clone()).with_hashlock(h), Branch::single(b.clone()).with_after(500).with_hashlock(h)]).unwrap();
        assert!(htlc_parts(&odd).is_none());
        // The claim side has a delay of its own.
        let odd = Policy::new(vec![Branch::single(a.clone()).with_hashlock(h).with_after(900), Branch::single(b.clone()).with_after(500)]).unwrap();
        assert!(htlc_parts(&odd).is_none());
        // A third way out.
        let odd = Policy::new(vec![Branch::single(a.clone()).with_hashlock(h), Branch::single(b.clone()).with_after(500), Branch::single(b.clone()).with_older(1)]).unwrap();
        assert!(htlc_parts(&odd).is_none());
        // One key on both sides.
        let odd = Policy::new(vec![Branch::single(a.clone()).with_hashlock(h), Branch::single(a.clone()).with_after(500)]).unwrap();
        assert!(htlc_parts(&odd).is_none());
        assert_eq!(earliest_height(&p), 0);
        assert_eq!(earliest_height(&Policy::htlc(h, a, b, 200_000).unwrap()), 200_000 - 1 - u64::from(MAX_OLDER));
    }
}
