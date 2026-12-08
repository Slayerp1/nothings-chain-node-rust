# Changes

## Unreleased

- A public test network: `--testnet` in `nothings` and Nothings Core, addresses `Ntst...`, port
  19100, difficulty from 1 so a processor can mine, two-minute nonblocks, retarget every 144.
- Seed addresses built into the programs from `contrib/seeds/<network>.txt`; anyone who keeps a
  node online can add theirs with a pull request. `--connect` skips them.
- `mine-genesis --testnet --message TEXT`, for the launch-day genesis.
- README: a table comparing Nothings with Bitcoin. Documents corrected for the v3 signatures
  (key lock, address prefixes) and pruning (not yet an option in the programs).
- [FAIR-LAUNCH.md](FAIR-LAUNCH.md): how the main network will start (no premine, genesis mined in
  public on an announced day), and how to take part now.

## 0.2.0 (2026-12-08)

First public version. Pre-launch: the genesis is provisional and the code is unaudited.

- Consensus: every input signed twice, with two quantum-safe methods on unrelated mathematics:
  ML-DSA-87 (FIPS 204, lattices) and SLH-DSA-SHA2-256s (FIPS 205, hash-based), both at NIST's
  highest security category; both must verify. An input is about 37 KB, so nonblocks are up to
  8 MB and transactions up to 1 MB. Spending policies (multisig, hash locks, absolute and
  relative time locks), version-bit upgrades, exact 21,443,252-coin supply.
- Storage: block files with a database index, crash recovery, reindex, pruning.
- Network: post-quantum encrypted transport, headers-first sync, an address book that resists
  poisoning, and connections shaped like Bitcoin Core's: listening by default, 8 ordinary and
  2 nonblocks-only outbound peers, the public address learned from peers. On a busy machine
  the connection manager no longer dials twice for one slot nor drops a good peer in place of
  one it already closed, and an address tried in the last ten minutes is put last rather
  than never used (as in Bitcoin Core). The height shown for a peer follows it as it syncs.
- `nothings`: the terminal node with wallet, CPU/GPU miner and commands for a running node;
  static Linux builds (x86_64, aarch64) and a hardened systemd service.
- Miner: a nonblock found on a tip that has already moved on is not submitted, so the
  "stale" counter no longer counts races between the miner's own threads.
- Nothings Core: the desktop app with wallet, miner, contracts and settings.
