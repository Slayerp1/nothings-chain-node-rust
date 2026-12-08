# Changes

## Unreleased

- Miner: a nonblock found on a tip that has already moved on is no longer submitted, so with
  many threads on a fast network the "stale" counter no longer counts races between our own
  threads.
- Network: the height shown for a peer now follows it as it syncs (from the headers and
  nonblocks it sends and asks for), instead of staying at the height it had when it connected.
- README: screenshots of Nothings Core and the terminal node.

## 0.2.0 (2026-12-08)

First public version. Pre-launch: the genesis is provisional and the code is unaudited.

- Consensus: hybrid Ed25519 + ML-DSA-44 signatures, spending policies (multisig, hash locks,
  absolute and relative time locks), version-bit upgrades, exact 21,443,252-coin supply.
- Storage: block files with a database index, crash recovery, reindex, pruning.
- Network: post-quantum encrypted transport, headers-first sync, an address book that resists
  poisoning, and connections shaped like Bitcoin Core's: listening by default, 8 ordinary and
  2 nonblocks-only outbound peers, the public address learned from peers. On a busy machine
  the connection manager no longer dials twice for one slot nor drops a good peer in place of
  one it already closed, and an address tried in the last ten minutes is put last rather
  than never used (as in Bitcoin Core).
- `nothings`: the terminal node with wallet, CPU/GPU miner and commands for a running node;
  static Linux builds (x86_64, aarch64) and a hardened systemd service.
- Nothings Core: the desktop app with wallet, miner, contracts and settings.
