//! Protection against abusive peers: misbehaviour scores, token-bucket rate
//! limits, a ban list by IP address and connection limits. Pure logic with the
//! clock passed in, so every rule is unit-tested without sockets.
//!
//! Peers are identified by their socket address only. Nothing a peer sends
//! (including any "forwarded for" claim) is ever trusted to name an address.

use std::collections::HashMap;
use std::net::IpAddr;

/// Score at which a peer is banned and disconnected.
pub const BAN_THRESHOLD: u32 = 100;

/// Misbehaviour points. Provable cheating bans at once; protocol sloppiness
/// accumulates; benign outcomes (a fee that is too low, an unknown parent) cost nothing.
pub mod points {
    pub const INVALID_NONBLOCK: u32 = 100;
    pub const MALFORMED: u32 = 100;
    pub const HANDSHAKE: u32 = 100;
    pub const TOO_MANY_ITEMS: u32 = 50;
    pub const INVALID_TX: u32 = 20;
    pub const RATE_EXCEEDED: u32 = 20;
    pub const USELESS_HEADERS: u32 = 20;
    pub const UNSOLICITED: u32 = 10;
}

#[derive(Debug, Default, Clone)]
pub struct Misbehavior {
    score: u32,
}

impl Misbehavior {
    /// Add points; `true` once the ban threshold is reached.
    pub fn add(&mut self, p: u32) -> bool {
        self.score = self.score.saturating_add(p);
        self.score >= BAN_THRESHOLD
    }
    pub fn score(&self) -> u32 {
        self.score
    }
}

/// A token bucket: holds up to `capacity` units, refills `rate_per_sec`.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    rate_per_sec: f64,
    last_ms: u64,
}

impl TokenBucket {
    pub fn new(capacity: f64, rate_per_sec: f64, now_ms: u64) -> Self {
        Self { capacity, tokens: capacity, rate_per_sec, last_ms: now_ms }
    }

    /// Take `cost` units if available.
    pub fn allow(&mut self, cost: f64, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.last_ms = self.last_ms.max(now_ms);
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Bans by IP address (all ports), with an expiry in seconds.
#[derive(Debug, Default)]
pub struct BanList {
    until: HashMap<IpAddr, u64>,
}

impl BanList {
    pub fn ban(&mut self, ip: IpAddr, until_secs: u64) {
        let e = self.until.entry(ip).or_insert(0);
        *e = (*e).max(until_secs);
    }
    pub fn is_banned(&self, ip: IpAddr, now_secs: u64) -> bool {
        self.until.get(&ip).is_some_and(|u| *u > now_secs)
    }
    pub fn unban(&mut self, ip: IpAddr) {
        self.until.remove(&ip);
    }
    pub fn purge(&mut self, now_secs: u64) {
        self.until.retain(|_, u| *u > now_secs);
    }
    pub fn len(&self) -> usize {
        self.until.len()
    }
    pub fn is_empty(&self) -> bool {
        self.until.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_inbound: usize,
    pub max_outbound: usize,
    pub max_per_ip: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Banned,
    InboundFull,
    TooManyFromIp,
}

/// Decide whether a new inbound connection may be accepted.
pub fn admit_inbound(limits: &Limits, bans: &BanList, ip: IpAddr, now_secs: u64, inbound_now: usize, from_ip_now: usize) -> Result<(), Refusal> {
    if bans.is_banned(ip, now_secs) {
        return Err(Refusal::Banned);
    }
    // The per-address cap comes first: a connection that could never be admitted must not
    // look like "full", or the node would evict an honest peer to make room for it.
    if from_ip_now >= limits.max_per_ip {
        return Err(Refusal::TooManyFromIp);
    }
    if inbound_now >= limits.max_inbound {
        return Err(Refusal::InboundFull);
    }
    Ok(())
}

/// What the eviction rule knows about one inbound connection.
#[derive(Clone, Debug)]
pub struct EvictCand {
    pub id: u64,
    /// Network group (/16) of the remote address.
    pub group: [u8; 5],
    /// Seconds since it connected.
    pub age: u64,
    /// Last time (unix seconds, 0 = never) it gave us a new nonblock / transaction.
    pub last_block: u64,
    pub last_tx: u64,
    /// Finished the handshake.
    pub ready: bool,
}

const PROTECT_OLDEST: usize = 8;
const PROTECT_BLOCK: usize = 4;
const PROTECT_TX: usize = 4;
/// Peers from distinct network groups kept whatever they do (as in Bitcoin Core).
const PROTECT_NETGROUP: usize = 4;

/// Pick an inbound peer to drop so that a newcomer can take its place, or `None`
/// when everyone deserves to stay. Peers that have been connected longest and
/// those that recently gave us new nonblocks or transactions are protected, so an
/// attacker cannot push out the useful peers by opening connections; from the
/// rest, the youngest peer of the most crowded network group goes, which is
/// where a flood from few addresses piles up.
///
/// Before all that, a few peers from distinct network groups are kept, picked in an order
/// only this node knows (`key` is secret and random per node): an attacker with addresses in
/// many groups still cannot tell which of its connections would push out an honest one.
pub fn choose_eviction(cands: &[EvictCand], key: u64) -> Option<u64> {
    let mut pool: Vec<&EvictCand> = cands.iter().collect();
    let rank = |c: &EvictCand| {
        let mut b = key.to_le_bytes().to_vec();
        b.extend_from_slice(&c.group);
        let h = crate::hash::sha256d(&b);
        u64::from_le_bytes(h[..8].try_into().expect("8 bytes"))
    };
    pool.sort_by_key(|c| (rank(c), c.id));
    let mut groups = std::collections::HashSet::new();
    let kept: Vec<u64> = pool.iter().filter(|c| groups.insert(c.group)).take(PROTECT_NETGROUP).map(|c| c.id).collect();
    pool.retain(|c| !kept.contains(&c.id));
    for (n, key) in [(PROTECT_OLDEST, (|c: &EvictCand| c.age) as fn(&EvictCand) -> u64), (PROTECT_BLOCK, |c| c.last_block), (PROTECT_TX, |c| c.last_tx)] {
        pool.sort_by(|a, b| key(b).cmp(&key(a)).then(a.id.cmp(&b.id)));
        let keep = pool.iter().take(n).filter(|c| key(c) > 0).count();
        pool.drain(..keep);
    }
    let mut size: std::collections::HashMap<[u8; 5], usize> = std::collections::HashMap::new();
    for c in &pool {
        *size.entry(c.group).or_insert(0) += 1;
    }
    pool.into_iter()
        .max_by(|a, b| {
            size[&a.group]
                .cmp(&size[&b.group])
                .then(b.age.cmp(&a.age)) // youngest within the group
                .then(a.id.cmp(&b.id))
        })
        .map(|c| c.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_accumulate_to_a_ban_and_provable_cheating_bans_at_once() {
        let mut m = Misbehavior::default();
        assert!(!m.add(points::UNSOLICITED));
        assert!(!m.add(points::INVALID_TX));
        assert_eq!(m.score(), 30);
        assert!(m.add(points::TOO_MANY_ITEMS * 2)); // 130
        assert!(Misbehavior::default().add(points::INVALID_NONBLOCK));
        assert!(Misbehavior::default().add(points::MALFORMED));
        let mut huge = Misbehavior::default();
        huge.add(u32::MAX);
        assert!(huge.add(u32::MAX), "saturates instead of wrapping around to zero");
    }

    #[test]
    fn a_token_bucket_allows_bursts_then_the_refill_rate() {
        let mut b = TokenBucket::new(10.0, 5.0, 0);
        assert!((0..10).all(|_| b.allow(1.0, 0)), "the burst");
        assert!(!b.allow(1.0, 0), "empty");
        assert!(!b.allow(1.0, 100), "0.5 tokens after 100 ms");
        assert!(b.allow(1.0, 250), "1.25 tokens after 250 ms");
        assert!(!b.allow(1.0, 250));
        assert!(b.allow(10.0, 100_000), "refills only up to its capacity");
        assert!(!b.allow(0.5, 100_000));
        assert!(!b.allow(11.0, 1_000_000), "a request bigger than the capacity can never pass");
    }

    #[test]
    fn bans_expire_and_apply_to_every_port_of_an_ip() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let other: IpAddr = "203.0.113.10".parse().unwrap();
        let mut bans = BanList::default();
        bans.ban(ip, 1_000);
        assert!(bans.is_banned(ip, 999) && !bans.is_banned(ip, 1_000));
        assert!(!bans.is_banned(other, 0));
        bans.ban(ip, 500); // a shorter ban never shortens a longer one
        assert!(bans.is_banned(ip, 999));
        bans.purge(2_000);
        assert!(bans.is_empty());
        bans.ban(ip, 9_999);
        bans.unban(ip);
        assert!(!bans.is_banned(ip, 0));
    }

    #[test]
    fn connection_limits() {
        let limits = Limits { max_inbound: 3, max_outbound: 8, max_per_ip: 1 };
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let mut bans = BanList::default();
        assert_eq!(admit_inbound(&limits, &bans, ip, 0, 0, 0), Ok(()));
        assert_eq!(admit_inbound(&limits, &bans, ip, 0, 0, 1), Err(Refusal::TooManyFromIp));
        assert_eq!(admit_inbound(&limits, &bans, ip, 0, 3, 0), Err(Refusal::InboundFull));
        assert_eq!(admit_inbound(&limits, &bans, ip, 0, 3, 1), Err(Refusal::TooManyFromIp), "never 'full' for an address that is over its own cap");
        bans.ban(ip, 100);
        assert_eq!(admit_inbound(&limits, &bans, ip, 50, 0, 0), Err(Refusal::Banned));
        assert_eq!(admit_inbound(&limits, &bans, ip, 150, 0, 0), Ok(()), "the ban has run out");
    }

    fn cand(id: u64, group: u8, age: u64, last_block: u64, last_tx: u64) -> EvictCand {
        EvictCand { id, group: [4, group, 0, 0, 0], age, last_block, last_tx, ready: true }
    }

    #[test]
    fn eviction_drops_the_youngest_of_the_most_crowded_group_and_spares_the_useful() {
        // 12 old, quiet, diverse peers (protected by age: 8 oldest) ...
        let mut c: Vec<EvictCand> = (0..12).map(|i| cand(i, i as u8, 10_000 - i, 0, 0)).collect();
        // ... plus an attacker group of 6 fresh connections, one of them 1s old.
        for i in 0..6 {
            c.push(cand(100 + i, 200, 5 + i, 0, 0));
        }
        for key in 0..50 {
            let v = choose_eviction(&c, key).unwrap();
            assert!((100..106).contains(&v), "the flood group pays, not the diverse veterans");
            // The youngest of that group (age 5), unless the secret order happened to keep it.
            assert!(v <= 101, "youngest of that group that is not kept");
        }
    }

    #[test]
    fn peers_that_deliver_blocks_are_protected_even_when_young_and_crowded() {
        let mut c: Vec<EvictCand> = (0..8).map(|i| cand(i, i as u8, 10_000, 0, 0)).collect();
        // Four young peers in one group, all delivering nonblocks recently: protected.
        for i in 0..4 {
            c.push(cand(50 + i, 99, 10 + i, 1_000 + i, 0));
        }
        // Young freeloaders in the same group are the only candidates left.
        for i in 0..6 {
            c.push(cand(60 + i, 99, 3 + i, 0, 0));
        }
        for key in 0..50 {
            let v = choose_eviction(&c, key).unwrap();
            assert!((60..66).contains(&v), "a freeloader goes, never one that delivers nonblocks");
        }
    }

    #[test]
    fn nothing_is_evicted_when_everyone_is_protected() {
        let c: Vec<EvictCand> = (0..5).map(|i| cand(i, i as u8, 100 + i, 0, 0)).collect();
        assert_eq!(choose_eviction(&c, 7), None);
        assert_eq!(choose_eviction(&[], 7), None);
    }
}
