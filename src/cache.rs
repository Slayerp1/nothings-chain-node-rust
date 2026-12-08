//! Byte-budgeted LRU cache used for nonblocks, undo data and UTXO entries.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

pub struct Lru<K, V> {
    cap: usize,
    bytes: usize,
    tick: u64,
    map: HashMap<K, (V, usize, u64)>,
    order: BTreeMap<u64, K>,
}

impl<K: Hash + Eq + Copy, V: Clone> Lru<K, V> {
    pub fn new(cap: usize) -> Self {
        Self { cap, bytes: 0, tick: 0, map: HashMap::new(), order: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn set_capacity(&mut self, cap: usize) {
        self.cap = cap;
        self.evict();
    }

    pub fn get(&mut self, k: &K) -> Option<V> {
        let (v, _, t) = self.map.get_mut(k)?;
        self.order.remove(t);
        self.tick += 1;
        *t = self.tick;
        self.order.insert(self.tick, *k);
        Some(v.clone())
    }

    pub fn remove(&mut self, k: &K) {
        if let Some((_, s, t)) = self.map.remove(k) {
            self.bytes -= s;
            self.order.remove(&t);
        }
    }

    pub fn put(&mut self, k: K, v: V, size: usize) {
        self.remove(&k);
        self.tick += 1;
        self.map.insert(k, (v, size, self.tick));
        self.order.insert(self.tick, k);
        self.bytes += size;
        self.evict();
    }

    /// Always keeps the entry inserted last, even if it alone exceeds the cap.
    fn evict(&mut self) {
        while self.bytes > self.cap && self.map.len() > 1 {
            let (&oldest, &key) = self.order.iter().next().expect("non-empty");
            self.order.remove(&oldest);
            if let Some((_, s, _)) = self.map.remove(&key) {
                self.bytes -= s;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used_within_budget() {
        let mut c: Lru<u8, u8> = Lru::new(30);
        for i in 0..3u8 {
            c.put(i, i, 10);
        }
        assert!(c.get(&0).is_some()); // touch 0: now 1 is the oldest
        c.put(3, 3, 10); // over budget: evict 1
        assert!(c.get(&1).is_none());
        assert!(c.get(&0).is_some() && c.get(&2).is_some() && c.get(&3).is_some());
        assert_eq!(c.bytes(), 30);
        c.put(9, 9, 100); // an oversized entry is kept, alone
        assert_eq!(c.len(), 1);
        c.remove(&9);
        assert!(c.is_empty() && c.bytes() == 0);
    }

    #[test]
    fn shrinking_capacity_evicts() {
        let mut c: Lru<u8, u8> = Lru::new(100);
        for i in 0..5u8 {
            c.put(i, i, 10);
        }
        c.set_capacity(20);
        assert_eq!(c.len(), 2);
        assert!(c.get(&4).is_some() && c.get(&3).is_some());
    }
}
