# Status: what is done, what is left

Version 0.2.0 is the first public release. The software works end to end (wallet, mining,
network, desktop app), but the main network has **not launched** and the code has **not been
audited**. This page says what is finished, what is left before launch, and how it was tested.

## Stages

| Stage | What | Status |
|---|---|---|
| 1 | Core rules: integer amounts, one encoding per object, double signatures, Merkle tree, proof of work and difficulty | done |
| 2 | Competing branches: total work, undo data, switching between branches | done |
| 3 | Disk storage, database, rebuild from files, crash recovery, pruning, address index | done |
| 4 | Waiting payments (mempool) and relay rules | done |
| 5 | Network: encrypted connections, sync, finding peers, defence against hostile peers | done |
| 6 | Wallet, miner (processor and graphics card), terminal commands, desktop app | done; **no public API yet** for mining pools and block explorers |
| 7 | Hardening | **in progress**, see below |
| 8 | Independent security review | not started |
| 9 | Launch: final genesis, frozen parameters, signed release files | not started (0.2.0 is published, unsigned, before launch) |

The rule for every stage: no rule of the chain is merged without a test that fails without it.

## Stage 7: hardening

Done:

- No `unsafe` code in the chain library or the programs (`#![forbid(unsafe_code)]`). The only
  `unsafe` in this repository, the OpenCL calls for graphics cards, is kept apart in
  `crates/gpu`, which knows nothing about the chain. Dependencies have their own.
- Integer overflow checks stay on in release builds.
- Fuzzing: every decoder, the network stream, the mempool file and nonblock acceptance are fed
  mutated data (`tests/fuzz.rs`), as part of `cargo test`. Long run:
  `FUZZ_ITERS=1500000 cargo test --release --test fuzz` (passed 2026-12-04 on Windows).
- `cargo audit` (2026-12-08): no known vulnerabilities; one "unmaintained" warning for the
  indirect dependency `proc-macro-error2`.
- Signatures are ML-DSA-87 + SLH-DSA-SHA2-256s, both quantum-safe (since 2026-12-08; before
  that Ed25519 + ML-DSA-44). The ML-DSA code is tested on its portable and x86 AVX2 paths
  (Intel Core i5-14600KF) and checked byte for byte against a second, independent
  implementation (`tests/mldsa_crosscheck.rs`). Its ARM (NEON) path was tested natively with
  ML-DSA-44 and runs in the tests on any ARM machine, but has not been run with ML-DSA-87 yet.
  SLH-DSA has no second implementation to compare with in this repository yet.
- Continuous integration: formatting, lints and every test on Linux and Windows for every
  change (`.github/workflows/ci.yml`).

Open:

- Coverage-guided fuzzing (`cargo fuzz`, needs the nightly toolchain, easiest on Linux).
- `cargo deny` (licences, sources, duplicate crates) and a reproducible build.
- A password on the wallet file, and owner-only permissions for it on Windows.
- A decision about majority mining power (checkpoints, a maximum reorganisation depth, merged
  mining or another proof of work). Changing the proof of work is only cheap before launch.

## Before launch

- At least one long-running seed node, with its address built into the software.
- The final genesis. The current one (difficulty about 35, time 1796723274) is provisional.
- A test between machines in different places over the internet. So far:
  - a five-node network in Docker on one computer (sync, relay, payments, a split and its
    reorganisation, restarts; 2026-12-07), see [TESTNET.md](../contrib/docker/TESTNET.md);
  - three Ubuntu Server 26.04 virtual machines in Hyper-V with the firewall on (2026-12-08):
    the release archive installed with `install.sh` as a systemd service, discovery from a
    single address, 1,500 payments relayed to all three in seconds and mined, a machine
    switched off hard, a node restarted while its peer was gone, a full reboot, and a Windows
    node joining them.

  Both were run with the earlier Ed25519 + ML-DSA-44 signatures (payments about 4 KB). With
  ML-DSA-87 + SLH-DSA payments are about 37 KB and take about 0.4 s to sign, so these tests,
  above all the 1,500-payment flood, should be repeated.
- Mining on a graphics card on a Linux server with a real card (the steps are in
  [SERVER.md](SERVER.md) but have not been run on such a server yet).

## Known gaps

- The `nothings` terminal program has no contracts yet (shared addresses, savings, swaps)
  beyond `wallet key`; Nothings Core and the library have them.
- No checkpoints, assumed-valid nonblock or minimum chain work are set: they are taken from the
  real chain at launch (see [DESIGN.md](DESIGN.md), section 3c).
- Payment channels are possible with the policy parts but not built.
- Data folders from before 0.2.0 cannot be read (`WrongGenesis`): delete the chain folder and
  the node syncs again. Wallet words and addresses are unchanged.

## Build and test

```sh
cargo build --release
cargo test --release --workspace
cargo audit
```

The release files are built by `contrib/release/package.ps1` (Windows zip, static Linux
archives for x86_64 and aarch64, checksums).

## Commands

```sh
nothings help                        # every command, with its options
nothings wallet new                  # create a wallet; write down the 24 words
nothings wallet new-address          # one more receiving address
nothings wallet rescan [N]           # after a restore: find coins on the first N addresses (node stopped)
nothings node --mine                 # node and processor miner in this terminal
nothings node --mine --gpu           # mine on the graphics card (OpenCL)
nothings node --no-listen            # do not accept peers (by default they are accepted on port 9000)
nothings node --connect IP:9000      # connect to a given node
nothings status                      # from another terminal: height, peers, mining, balance
nothings send ADDRESS 1.5            # pay; shows the fee and asks first
nothings stop                        # stop the node cleanly
nothings-core                        # the desktop app
```

Add `--regtest` for the private test network and `--dir PATH` to choose the data folder.

| System | Data folder of `nothings` | Data folder of Nothings Core |
|---|---|---|
| Windows | `%APPDATA%\Nothings Node` | `%APPDATA%\Nothings` |
| macOS | `~/Library/Application Support/Nothings Node` | `~/Library/Application Support/Nothings` |
| Linux | `~/.nothings` | `~/.nothings` |

On a server, run `nothings node` under a service manager: it stops cleanly on a TERM signal.

`mine-genesis` mines the genesis nonblock of the main network (on a graphics card if there is
one).
