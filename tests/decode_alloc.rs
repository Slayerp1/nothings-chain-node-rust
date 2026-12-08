//! Regression (found in the 2026-12 audit): `Nonblock::decode` used to reserve
//! `count * size_of::<Transaction>()` bytes from a count bounded only by the bytes
//! left, about 80 bytes of memory per byte received. An 8.1 MB "nonblock" message,
//! sent before any proof-of-work check, asked for about 650 MB at once.
//! A test binary of its own: it counts allocations with a global allocator.

use nothings_chain::nonblock::{HEADER_SIZE, Nonblock};
use nothings_chain::tx::MIN_TX_BYTES;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Peak;
static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Peak {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LARGEST.fetch_max(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Peak = Peak;

const PAYLOAD: usize = 8_100_000; // net::wire::MAX_NONBLOCK_WIRE

fn largest_allocation_decoding(b: &[u8]) -> usize {
    LARGEST.store(0, Ordering::Relaxed);
    assert!(Nonblock::decode(b).is_err());
    LARGEST.load(Ordering::Relaxed)
}

#[test]
fn a_huge_transaction_count_is_refused_before_allocating() {
    let mut b = vec![0u8; HEADER_SIZE];
    let n = (PAYLOAD - HEADER_SIZE - 5) as u32;
    b.push(0xfe);
    b.extend_from_slice(&n.to_le_bytes());
    b.resize(PAYLOAD, 0);
    let largest = largest_allocation_decoding(&b);
    assert!(largest < 1 << 20, "largest allocation {largest} bytes");
}

#[test]
fn many_tiny_transactions_cost_no_more_memory_than_the_message() {
    // As many transactions as the count check lets through, each the smallest
    // decodable one (no inputs, no outputs): memory stays in proportion to the message.
    let mut b = vec![0u8; HEADER_SIZE];
    let n = ((PAYLOAD - HEADER_SIZE - 5) / MIN_TX_BYTES) as u32;
    b.push(0xfe);
    b.extend_from_slice(&n.to_le_bytes());
    b.resize(PAYLOAD, 0);
    let largest = largest_allocation_decoding(&b);
    // The vector doubles as it grows, so up to twice what the items need.
    assert!(largest <= 2 * PAYLOAD, "largest allocation {largest} bytes for a {PAYLOAD}-byte message");
}

#[test]
fn the_smallest_valid_transaction_is_min_tx_bytes() {
    // The count bound must never refuse a valid nonblock: a coinbase with one output
    // and no memo is the smallest valid transaction there is.
    use nothings_chain::tx::{Transaction, TxOut};
    let cb = Transaction::new_coinbase(1, vec![TxOut { value: 1, lock: [0; 32] }]);
    cb.check().unwrap();
    assert_eq!(cb.encode().len(), MIN_TX_BYTES);
}
