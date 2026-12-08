//! Address manager: which peers we know of and which we try, built to resist
//! eclipse attacks (an attacker filling our peer table so every connection we make
//! goes to the attacker).
//!
//! The ideas, as in Bitcoin's design:
//! * Two tables of buckets. `new` holds addresses we only heard about, `tried` holds
//!   those we really connected to. Only a successful connection (`good`) moves an
//!   address into `tried`, so an attacker cannot just announce its way in there.
//! * A secret per-node key decides which bucket and slot an address gets. Nobody can
//!   aim addresses at chosen buckets, and two nodes lay their tables out differently.
//! * An address announced by peers from one network group (its /16) can only reach a
//!   small, fixed share of the `new` buckets, however many addresses it announces.
//! * A collision never evicts a live entry: a newcomer simply does not get in (only
//!   entries that are clearly dead make room), so flooding cannot push honest
//!   addresses out.
//! * Outbound connections are spread over distinct network groups.
//!
//! Pure logic: the clock and the randomness are passed in, so every rule is tested.

use crate::codec::{Reader, write_varint};
use crate::hash::sha256d;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// A network group: an IPv4 /16 or an IPv6 /32; `[0; 5]` for local and private addresses.
pub type Group = [u8; 5];

/// `sample` always returns at least this many (if known), whatever the percentage says.
pub const MIN_REPLY: usize = 10;
const MAX_AGE_SECS: u64 = 30 * 24 * 3600;
const MAX_FUTURE_SECS: u64 = 10 * 60;
const FILE_MAGIC: &[u8; 4] = b"NTHA";
const FILE_VERSION: u32 = 1;

#[derive(Clone, Debug)]
pub struct AddrManConfig {
    pub new_buckets: usize,
    pub tried_buckets: usize,
    pub bucket_size: usize,
    /// How many `new` buckets one (address group, source group) pair spreads over.
    pub new_buckets_per_source_group: u64,
    /// How many `tried` buckets one address group spreads over.
    pub tried_buckets_per_group: u64,
    /// Accept loopback and private addresses (tests, private networks).
    pub allow_local: bool,
}

impl Default for AddrManConfig {
    fn default() -> Self {
        // Bitcoin's proportions: one source group can reach 64 of the 1024 new buckets,
        // so at most 4096 of 65 536 slots (6%), however many addresses it announces.
        Self { new_buckets: 1024, tried_buckets: 256, bucket_size: 64, new_buckets_per_source_group: 64, tried_buckets_per_group: 8, allow_local: false }
    }
}

/// An address as it travels between peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetAddr {
    pub addr: SocketAddr,
    /// Seconds since the epoch at which the peer last saw it alive.
    pub time: u64,
}

#[derive(Clone, Debug)]
struct Info {
    time: u64,
    source: Group,
    tried: bool,
    attempts: u32,
    last_try: u64,
    last_success: u64,
}

pub struct AddrMan {
    key: [u8; 32],
    cfg: AddrManConfig,
    new: Vec<Option<SocketAddr>>,
    tried: Vec<Option<SocketAddr>>,
    info: HashMap<SocketAddr, Info>,
}

pub fn group_of(addr: &SocketAddr) -> Group {
    match addr.ip() {
        IpAddr::V4(v4) => {
            if !is_routable_v4(v4) {
                return [0; 5];
            }
            let o = v4.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return group_of(&SocketAddr::new(IpAddr::V4(v4), addr.port()));
            }
            if !is_routable_v6(v6) {
                return [0; 5];
            }
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

fn is_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
        || o[0] == 0
        || o[0] >= 240)
}

fn is_routable_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] == 0x2001 && s[1] == 0x0db8))
}

/// Is `addr` an address a remote peer could actually reach (public)?
pub fn is_routable(addr: &SocketAddr) -> bool {
    group_of(addr) != [0; 5]
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddrFileError {
    #[error("address file is damaged or of an unknown format")]
    Invalid,
}

impl AddrMan {
    pub fn new(cfg: AddrManConfig) -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("system randomness");
        Self::with_key(key, cfg)
    }

    pub fn with_key(key: [u8; 32], cfg: AddrManConfig) -> Self {
        let (n, t, s) = (cfg.new_buckets, cfg.tried_buckets, cfg.bucket_size);
        Self { key, cfg, new: vec![None; n * s], tried: vec![None; t * s], info: HashMap::new() }
    }

    fn h(&self, parts: &[&[u8]]) -> u64 {
        let mut buf = self.key.to_vec();
        for p in parts {
            buf.extend_from_slice(p);
        }
        u64::from_le_bytes(sha256d(&buf)[..8].try_into().unwrap())
    }

    fn addr_bytes(a: &SocketAddr) -> Vec<u8> {
        let mut v = match a.ip() {
            IpAddr::V4(i) => i.to_ipv6_mapped().octets().to_vec(),
            IpAddr::V6(i) => i.octets().to_vec(),
        };
        v.extend_from_slice(&a.port().to_be_bytes());
        v
    }

    /// Slot in the `new` table: the (address group, source group) pair picks one of a
    /// few buckets, and the key makes the choice unpredictable.
    fn new_slot(&self, addr: &SocketAddr, source: &Group) -> usize {
        let ag = group_of(addr);
        let inner = self.h(&[b"n", &ag, source]) % self.cfg.new_buckets_per_source_group;
        let bucket = (self.h(&[b"N", source, &inner.to_le_bytes()]) % self.cfg.new_buckets as u64) as usize;
        let pos = (self.h(&[b"S", &(bucket as u64).to_le_bytes(), &Self::addr_bytes(addr)]) % self.cfg.bucket_size as u64) as usize;
        bucket * self.cfg.bucket_size + pos
    }

    fn tried_slot(&self, addr: &SocketAddr) -> usize {
        let ag = group_of(addr);
        let inner = self.h(&[b"t", &Self::addr_bytes(addr)]) % self.cfg.tried_buckets_per_group;
        let bucket = (self.h(&[b"T", &ag, &inner.to_le_bytes()]) % self.cfg.tried_buckets as u64) as usize;
        let pos = (self.h(&[b"U", &(bucket as u64).to_le_bytes(), &Self::addr_bytes(addr)]) % self.cfg.bucket_size as u64) as usize;
        bucket * self.cfg.bucket_size + pos
    }

    fn is_terrible(i: &Info, now: u64) -> bool {
        let stale = now.saturating_sub(i.time) > MAX_AGE_SECS;
        let failing = i.last_success == 0 && i.attempts >= 3 && now.saturating_sub(i.last_try) > 60;
        let broken = i.last_success > 0 && i.attempts >= 10 && now.saturating_sub(i.last_success) > 7 * 24 * 3600;
        stale || failing || broken
    }

    pub fn len(&self) -> usize {
        self.info.len()
    }
    pub fn is_empty(&self) -> bool {
        self.info.is_empty()
    }
    pub fn tried_len(&self) -> usize {
        self.info.values().filter(|i| i.tried).count()
    }
    pub fn contains(&self, a: &SocketAddr) -> bool {
        self.info.contains_key(a)
    }
    pub fn is_tried(&self, a: &SocketAddr) -> bool {
        self.info.get(a).is_some_and(|i| i.tried)
    }
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.info.keys().copied().collect()
    }

    fn sane(&self, a: &NetAddr, now: u64) -> Option<u64> {
        if a.addr.port() == 0 || (!self.cfg.allow_local && !is_routable(&a.addr)) || a.addr.ip().is_unspecified() || a.addr.ip().is_multicast() {
            return None;
        }
        // An address claimed to be seen in the future is clamped; an ancient one is ignored.
        let t = if a.time > now + MAX_FUTURE_SECS { now.saturating_sub(5 * 24 * 3600) } else { a.time };
        (now.saturating_sub(t) <= MAX_AGE_SECS).then_some(t)
    }

    /// Learn addresses announced by `source`. Returns how many were new to us.
    pub fn add(&mut self, addrs: &[NetAddr], source: &SocketAddr, now: u64) -> usize {
        let sg = group_of(source);
        let mut added = 0;
        for a in addrs {
            let Some(t) = self.sane(a, now) else { continue };
            if let Some(i) = self.info.get_mut(&a.addr) {
                i.time = i.time.max(t);
                continue;
            }
            let slot = self.new_slot(&a.addr, &sg);
            if let Some(old) = self.new[slot] {
                let dead = self.info.get(&old).is_none_or(|i| Self::is_terrible(i, now));
                if !dead {
                    continue; // a live entry is never evicted by a newcomer
                }
                self.info.remove(&old);
            }
            self.new[slot] = Some(a.addr);
            self.info.insert(a.addr, Info { time: t, source: sg, tried: false, attempts: 0, last_try: 0, last_success: 0 });
            added += 1;
        }
        added
    }

    /// We are about to dial `addr`.
    pub fn attempt(&mut self, addr: &SocketAddr, now: u64) {
        if let Some(i) = self.info.get_mut(addr) {
            i.attempts += 1;
            i.last_try = now;
        }
    }

    /// We completed a handshake with `addr`: it moves into `tried`. A different
    /// address already in that slot is demoted back to `new`, not lost.
    pub fn good(&mut self, addr: &SocketAddr, now: u64) {
        if !self.info.contains_key(addr) {
            let source = group_of(addr);
            self.info.insert(*addr, Info { time: now, source, tried: false, attempts: 0, last_try: now, last_success: 0 });
        }
        let (was_tried, source) = {
            let i = self.info.get_mut(addr).expect("inserted above");
            i.last_success = now;
            i.time = now;
            i.attempts = 0;
            (i.tried, i.source)
        };
        if was_tried {
            return;
        }
        let ns = self.new_slot(addr, &source);
        if self.new[ns] == Some(*addr) {
            self.new[ns] = None;
        }
        let ts = self.tried_slot(addr);
        if let Some(other) = self.tried[ts].filter(|o| o != addr) {
            let osrc = {
                let oi = self.info.get_mut(&other).expect("tried entries have info");
                oi.tried = false;
                oi.source
            };
            let os = self.new_slot(&other, &osrc);
            match self.new[os] {
                None => self.new[os] = Some(other),
                Some(x) if x == other => {}
                Some(_) => {
                    self.info.remove(&other); // its new slot is taken by a live entry: forgotten
                }
            }
        }
        self.tried[ts] = Some(*addr);
        self.info.get_mut(addr).expect("exists").tried = true;
    }

    /// Pick an address to dial: from `tried` about half the time, never one of the
    /// `avoid` groups (we already have an outbound peer there), and one tried in the
    /// last ten minutes only when there is nothing else.
    pub fn select(&self, rng: &mut dyn FnMut() -> u64, avoid: &HashSet<Group>, now: u64) -> Option<SocketAddr> {
        self.select_where(rng, avoid, now, &|_| true)
    }

    /// `select`, passing over addresses `ok` rejects (ones we are connected to or already
    /// dialling): a pick the caller cannot use must not crowd out one it can.
    pub fn select_where(&self, rng: &mut dyn FnMut() -> u64, avoid: &HashSet<Group>, now: u64, ok: &dyn Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        if self.info.is_empty() {
            return None;
        }
        let n_tried = self.info.values().filter(|i| i.tried).count();
        let prefer_tried = n_tried > 0 && (n_tried == self.info.len() || rng().is_multiple_of(2));
        let tables: [&Vec<Option<SocketAddr>>; 2] = if prefer_tried { [&self.tried, &self.new] } else { [&self.new, &self.tried] };
        // As in Bitcoin Core, an address tried in the last ten minutes comes last, not never:
        // on a small network it may be the only one there is, and one slow handshake must not
        // leave a node without peers for ten minutes.
        let mut recent = None;
        for table in tables {
            let len = table.len();
            let start = (rng() as usize) % len;
            for k in 0..len {
                let Some(a) = table[(start + k) % len] else { continue };
                if avoid.contains(&group_of(&a)) || !ok(&a) {
                    continue;
                }
                let i = &self.info[&a];
                if i.last_try > 0 && now.saturating_sub(i.last_try) < 600 {
                    recent = recent.or(Some(a));
                    continue;
                }
                return Some(a);
            }
        }
        recent
    }

    /// An address we have never connected to (still in `new`), for a feeler
    /// connection: dial it, see whether it answers, hang up. This is how entries
    /// become `tried` without occupying an outbound slot.
    pub fn select_new(&self, rng: &mut dyn FnMut() -> u64, now: u64) -> Option<SocketAddr> {
        let len = self.new.len();
        if len == 0 {
            return None;
        }
        let start = (rng() as usize) % len;
        (0..len).find_map(|k| {
            let a = self.new[(start + k) % len]?;
            let i = &self.info[&a];
            (!i.tried && (i.last_try == 0 || now.saturating_sub(i.last_try) >= 600)).then_some(a)
        })
    }

    /// A random sample to hand to a peer that asked (`getaddr`): at most `max`, at most
    /// `percent` of what we know, nothing that looks dead.
    pub fn sample(&self, max: usize, percent: usize, rng: &mut dyn FnMut() -> u64, now: u64) -> Vec<NetAddr> {
        let mut live: Vec<NetAddr> = self.info.iter().filter(|(_, i)| !Self::is_terrible(i, now)).map(|(a, i)| NetAddr { addr: *a, time: i.time }).collect();
        live.sort_by_key(|n| n.addr); // deterministic base order before shuffling
        // A share of a small book rounds down to nothing, which would leave a young
        // network unable to discover anyone: always reveal up to MIN_REPLY addresses.
        let take = max.min(live.len()).min((live.len() * percent / 100).max(MIN_REPLY));
        for i in 0..take {
            let j = i + (rng() as usize) % (live.len() - i);
            live.swap(i, j);
        }
        live.truncate(take);
        live
    }

    // ───────────── persistence ─────────────

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(FILE_MAGIC);
        o.extend_from_slice(&FILE_VERSION.to_le_bytes());
        o.extend_from_slice(&self.key);
        let mut entries: Vec<(&SocketAddr, &Info)> = self.info.iter().collect();
        entries.sort_by_key(|(a, _)| **a);
        write_varint(&mut o, entries.len() as u64);
        for (a, i) in entries {
            o.extend_from_slice(&Self::addr_bytes(a));
            o.extend_from_slice(&i.time.to_le_bytes());
            o.push(u8::from(i.tried));
            o.extend_from_slice(&i.attempts.to_le_bytes());
            o.extend_from_slice(&i.last_success.to_le_bytes());
            o.extend_from_slice(&i.source);
        }
        let sum = sha256d(&o);
        o.extend_from_slice(&sum);
        o
    }

    pub fn from_bytes(bytes: &[u8], cfg: AddrManConfig, now: u64) -> Result<AddrMan, AddrFileError> {
        if bytes.len() < 4 + 4 + 32 + 1 + 32 {
            return Err(AddrFileError::Invalid);
        }
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        if sha256d(body) != sum {
            return Err(AddrFileError::Invalid);
        }
        let bad = |_| AddrFileError::Invalid;
        let mut r = Reader::new(body);
        if r.array::<4>().map_err(bad)? != *FILE_MAGIC || r.u32().map_err(bad)? != FILE_VERSION {
            return Err(AddrFileError::Invalid);
        }
        let mut m = AddrMan::with_key(r.array().map_err(bad)?, cfg);
        let n = r.count(16 + 2 + 8 + 1 + 4 + 8 + 5).map_err(bad)?;
        let mut tried_list = Vec::new();
        for _ in 0..n {
            let ip16: [u8; 16] = r.array().map_err(bad)?;
            let port = u16::from_be_bytes(r.array().map_err(bad)?);
            let ip = Ipv6Addr::from(ip16);
            let addr = SocketAddr::new(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), port);
            let time = r.u64().map_err(bad)?;
            let tried = r.u8().map_err(bad)? != 0;
            let attempts = r.u32().map_err(bad)?;
            let last_success = r.u64().map_err(bad)?;
            let source: Group = r.array().map_err(bad)?;
            if m.sane(&NetAddr { addr, time }, now).is_none() {
                continue;
            }
            let slot = m.new_slot(&addr, &source);
            if m.new[slot].is_none() || tried {
                m.info.insert(addr, Info { time, source, tried: false, attempts, last_try: 0, last_success });
                if m.new[slot].is_none() {
                    m.new[slot] = Some(addr);
                }
                if tried {
                    tried_list.push(addr);
                }
            }
        }
        r.finish().map_err(bad)?;
        for a in tried_list {
            let ls = m.info[&a].last_success;
            m.good(&a, ls.max(1));
            m.info.get_mut(&a).expect("exists").last_success = ls;
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn a(x: u8, y: u8, z: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(x, y, z, 7)), port)
    }
    fn na(addr: SocketAddr) -> NetAddr {
        NetAddr { addr, time: NOW - 100 }
    }
    fn man(key: u8) -> AddrMan {
        AddrMan::with_key([key; 32], AddrManConfig::default())
    }
    fn rng_from(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed;
        move || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            s >> 16
        }
    }

    #[test]
    fn groups_are_slash_16_and_local_addresses_share_one_group() {
        assert_eq!(group_of(&a(8, 8, 1, 1)), group_of(&a(8, 8, 200, 2)));
        assert_ne!(group_of(&a(8, 8, 1, 1)), group_of(&a(8, 9, 1, 1)));
        for local in [a(127, 0, 0, 1), a(10, 1, 2, 3), a(192, 168, 1, 1), a(172, 16, 0, 9), a(169, 254, 1, 1), a(100, 64, 1, 1)] {
            assert_eq!(group_of(&local), [0; 5], "{local}");
            assert!(!is_routable(&local));
        }
        assert!(is_routable(&a(45, 33, 1, 1)));
    }

    #[test]
    fn unroutable_future_ancient_and_portless_addresses_are_not_accepted() {
        let mut m = man(1);
        let src = a(9, 9, 9, 1);
        assert_eq!(m.add(&[na(a(127, 0, 0, 1))], &src, NOW), 0, "loopback refused by default");
        assert_eq!(m.add(&[na(a(8, 8, 8, 0))], &src, NOW), 0, "port 0");
        assert_eq!(m.add(&[NetAddr { addr: a(8, 8, 8, 8), time: NOW - 40 * 24 * 3600 }], &src, NOW), 0, "ancient");
        // An address "seen in the future" is accepted but treated as seen 5 days ago, not trusted.
        assert_eq!(m.add(&[NetAddr { addr: a(8, 8, 9, 9), time: NOW + 10_000_000 }], &src, NOW), 1);
        let sample = m.sample(10, 100, &mut rng_from(1), NOW);
        assert_eq!(sample.len(), 1);
        assert!(sample[0].time < NOW);
        let mut local = AddrMan::with_key([1; 32], AddrManConfig { allow_local: true, ..AddrManConfig::default() });
        assert_eq!(local.add(&[na(a(127, 0, 0, 1))], &src, NOW), 1, "private networks can opt in");
    }

    #[test]
    fn the_secret_key_decides_the_layout() {
        let src = a(9, 9, 9, 1);
        let addrs: Vec<NetAddr> = (0..200u32).map(|i| na(a(20 + (i % 100) as u8, (i / 100) as u8, 1, 8333))).collect();
        let (mut m1, mut m2, mut m1b) = (man(1), man(2), man(1));
        m1.add(&addrs, &src, NOW);
        m2.add(&addrs, &src, NOW);
        m1b.add(&addrs, &src, NOW);
        assert_eq!(m1.new, m1b.new, "same key, same layout");
        assert_ne!(m1.new, m2.new, "another key lays the table out differently: an attacker cannot aim");
    }

    /// A distinct, routable source group for each i (honest peers are spread all over the net).
    fn src_for(i: u32) -> SocketAddr {
        a(81 + (i % 120) as u8, 1 + (i / 120 % 250) as u8, 5, 1)
    }

    /// The core eclipse defence: one source group floods; honest entries stay.
    #[test]
    fn a_flood_from_one_source_group_cannot_displace_honest_addresses_or_fill_the_table() {
        let mut m = man(7);
        // 3000 honest addresses, each learned from a peer in a different network group.
        let honest: Vec<SocketAddr> = (0..3_000u32).map(|i| a(30 + (i / 250) as u8, (i % 250) as u8, 1, 8333)).collect();
        for (i, h) in honest.iter().enumerate() {
            m.add(&[na(*h)], &src_for(i as u32), NOW);
        }
        let before: Vec<SocketAddr> = honest.iter().copied().filter(|h| m.contains(h)).collect();
        assert!(before.len() > 2_800, "nearly all honest addresses were stored ({} of 3000)", before.len());

        // The attacker, all in ONE /16, announces 200 000 addresses spread over many groups.
        let attacker_src = a(66, 66, 6, 6);
        let flood: Vec<NetAddr> = (0..200_000u32).map(|i| na(a(100 + (i % 120) as u8, (i / 120 % 250) as u8, (i % 250) as u8, 8333))).collect();
        for chunk in flood.chunks(1_000) {
            m.add(chunk, &attacker_src, NOW);
        }
        let kept = before.iter().filter(|h| m.contains(h)).count();
        assert_eq!(kept, before.len(), "a collision never evicts a live entry: every honest address survived");
        // The attacker is confined to its share: 64 inner buckets x 64 slots.
        let attacker_owned = m.info.values().filter(|i| i.source == group_of(&attacker_src)).count();
        let cfg = AddrManConfig::default();
        let cap = cfg.new_buckets_per_source_group as usize * cfg.bucket_size;
        assert!(attacker_owned <= cap, "attacker holds {attacker_owned} entries, cap {cap}");
        let share = attacker_owned * 100 / (cfg.new_buckets * cfg.bucket_size);
        assert!(share <= 7, "and that is {share}% of the whole table");
        // Honest addresses can still be added afterwards.
        let late = a(31, 200, 9, 8333);
        assert_eq!(m.add(&[na(late)], &src_for(5_000), NOW), 1);
    }

    #[test]
    fn only_a_real_connection_reaches_tried_and_a_collision_demotes_instead_of_losing() {
        let mut m = man(3);
        let all: Vec<SocketAddr> = (0..3_000u32).map(|i| a(40 + (i % 50) as u8, (i / 50) as u8, 1, 8333)).collect();
        for (i, x) in all.iter().enumerate() {
            m.add(&[na(*x)], &src_for(i as u32), NOW);
        }
        assert_eq!(m.tried_len(), 0, "announcements alone never reach tried");
        let known: Vec<SocketAddr> = all.iter().copied().filter(|x| m.contains(x)).collect();
        assert!(known.len() > 2_800);
        let before = m.len();
        for x in known.iter().take(1_500) {
            m.attempt(x, NOW);
            m.good(x, NOW);
            assert!(m.is_tried(x));
        }
        // Some promotions displace an earlier tried entry (demoted back to new); nothing is lost
        // except when the displaced entry's new-table slot is taken, which is rare.
        assert!(m.tried_len() > 1_200, "{} in tried", m.tried_len());
        assert!(before - m.len() <= 40, "{} entries vanished", before - m.len());
        let one = known[0];
        m.good(&one, NOW + 5);
        assert!(m.is_tried(&one), "the same address twice is harmless");
    }

    #[test]
    fn selection_avoids_groups_we_already_use_and_puts_recently_tried_addresses_last() {
        let mut m = man(4);
        let src = a(9, 9, 9, 1);
        let g1: Vec<NetAddr> = (0..20u8).map(|i| na(a(50, 1, i, 8333))).collect();
        let g2: Vec<NetAddr> = (0..20u8).map(|i| na(a(51, 2, i, 8333))).collect();
        m.add(&g1, &src, NOW);
        m.add(&g2, &src, NOW);
        let mut rng = rng_from(9);
        let avoid: HashSet<Group> = HashSet::from([group_of(&g1[0].addr)]);
        for _ in 0..50 {
            let pick = m.select(&mut rng, &avoid, NOW).expect("group 2 is available");
            assert_eq!(group_of(&pick), group_of(&g2[0].addr), "never a group we already have an outbound peer in");
        }
        let both: HashSet<Group> = HashSet::from([group_of(&g1[0].addr), group_of(&g2[0].addr)]);
        assert!(m.select(&mut rng, &both, NOW).is_none());
        // Recently tried: passed over for ten minutes while anything else is left,
        // still offered when it is the only address there is.
        let (tried, fresh) = (a(52, 3, 1, 8333), a(53, 4, 1, 8333));
        let mut two = man(5);
        two.add(&[na(tried), na(fresh)], &src, NOW);
        two.attempt(&tried, NOW);
        for _ in 0..50 {
            assert_eq!(two.select(&mut rng, &HashSet::new(), NOW + 60), Some(fresh));
        }
        let only_fresh_group: HashSet<Group> = HashSet::from([group_of(&fresh)]);
        assert_eq!(two.select(&mut rng, &only_fresh_group, NOW + 60), Some(tried), "the only one left");
        let picks: HashSet<SocketAddr> = (0..50).filter_map(|_| two.select(&mut rng, &HashSet::new(), NOW + 601)).collect();
        assert_eq!(picks.len(), 2, "after ten minutes both are ordinary candidates again");
        // An address the caller cannot use (already connected) never hides the one it can,
        // even a recently tried one.
        for _ in 0..50 {
            assert_eq!(two.select_where(&mut rng, &HashSet::new(), NOW + 60, &|x| *x != fresh), Some(tried));
        }
        assert_eq!(two.select_where(&mut rng, &HashSet::new(), NOW + 60, &|_| false), None);
    }

    #[test]
    fn dead_entries_make_room_and_are_not_shared() {
        let mut m = man(6);
        let src = a(9, 9, 9, 1);
        let x = a(53, 4, 1, 8333);
        m.add(&[na(x)], &src, NOW);
        for i in 0..3 {
            m.attempt(&x, NOW + i * 100);
        }
        // Three failed attempts and never a success: terrible after a minute.
        assert!(m.sample(10, 100, &mut rng_from(2), NOW + 1_000).is_empty(), "a dead address is not handed to peers");
        assert_eq!(m.sample(10, 100, &mut rng_from(2), NOW + 100).len(), 1, "a recent failure is not yet judged");
    }

    #[test]
    fn a_small_book_still_gives_a_young_network_something_to_discover() {
        let mut m = man(11);
        for i in 0..4u32 {
            m.add(&[na(a(50 + i as u8, 7, 1, 8333))], &src_for(i), NOW);
        }
        assert_eq!(m.sample(1_000, 23, &mut rng_from(4), NOW).len(), 4, "23% of 4 is 0, but a tiny book is shared whole");
        for i in 0..40u32 {
            m.add(&[na(a(60 + (i % 30) as u8, 9, 1, 8333))], &src_for(100 + i), NOW);
        }
        let n = m.len();
        assert_eq!(m.sample(1_000, 23, &mut rng_from(4), NOW).len(), (n * 23 / 100).max(10).min(n));
    }

    #[test]
    fn getaddr_replies_are_capped_by_count_and_by_share_of_what_we_know() {
        let mut m = man(8);
        let src = a(9, 9, 9, 1);
        for i in 0..2_000u32 {
            m.add(&[na(a(60 + (i % 100) as u8, (i / 100) as u8, 1, 8333))], &src_for(i), NOW);
        }
        let _ = src;
        let n = m.len();
        assert!(n > 1_000);
        let s = m.sample(1_000, 23, &mut rng_from(3), NOW);
        assert_eq!(s.len(), (n * 23 / 100).min(1_000));
        let unique: HashSet<_> = s.iter().map(|x| x.addr).collect();
        assert_eq!(unique.len(), s.len());
    }

    #[test]
    fn the_table_survives_a_restart_and_a_damaged_file_is_refused() {
        let mut m = man(9);
        let src = a(9, 9, 9, 1);
        let addrs: Vec<SocketAddr> = (0..300u32).map(|i| a(70 + (i % 60) as u8, (i / 60) as u8, 2, 8333)).collect();
        m.add(&addrs.iter().map(|x| na(*x)).collect::<Vec<_>>(), &src, NOW);
        let tried: Vec<SocketAddr> = m.addresses().into_iter().take(20).collect();
        for t in &tried {
            m.good(t, NOW);
        }
        let bytes = m.to_bytes();
        let back = AddrMan::from_bytes(&bytes, AddrManConfig::default(), NOW).unwrap();
        assert_eq!(back.len(), m.len());
        assert_eq!(back.key, m.key, "the secret key persists, so the layout is stable");
        for t in &tried {
            assert!(back.is_tried(t), "tried status survives");
        }
        let mut bad = bytes.clone();
        bad[bytes.len() / 2] ^= 1;
        assert_eq!(AddrMan::from_bytes(&bad, AddrManConfig::default(), NOW).err(), Some(AddrFileError::Invalid));
        assert!(AddrMan::from_bytes(&bytes[..10], AddrManConfig::default(), NOW).is_err());
    }
}
