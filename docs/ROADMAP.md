# Status: what is done, what is left

Version 0.3.0 is the current release (0.2.0 was the first public one). The software works end
to end (wallet, mining, network, desktop app), but the main network has **not launched** and the
code has **not been audited**. This page says what is finished, what is left before launch, and how it was tested.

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
| 8a | Public test network (`--testnet`): its own genesis, port 19100, `Ntst` addresses, difficulty a processor can mine | done; **needs volunteers** to run nodes |
| 8b | Seed addresses from `contrib/seeds/*.txt`, added by pull request | done; the lists are **empty** until volunteers add nodes |
| 9 | Launch: final genesis, frozen parameters, signed release files | not started (0.2.0 and 0.3.0 are published, unsigned, before launch); the rules are in [FAIR-LAUNCH.md](../FAIR-LAUNCH.md) |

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
  ML-DSA-44 and runs in the tests on any ARM machine, but has not been run with ML-DSA-87 yet ([#11](https://github.com/ailewang/nothings-chain-node-rust/issues/11)).
  SLH-DSA has no second implementation to compare with in this repository yet ([#6](https://github.com/ailewang/nothings-chain-node-rust/issues/6)).
- Continuous integration: formatting, lints and every test on Linux and Windows for every
  change (`.github/workflows/ci.yml`).
- An internal security review (December 2026) of the chain rules, storage, mempool, wallet,
  contracts and both programs; every finding is fixed and has a test (see the
  [changelog](../CHANGELOG.md)). The network code had only a partial look. This does not
  replace an independent review (stage 8).
- On Windows the data folder is closed to other accounts, as on Linux and macOS.
- A password on the wallet file, Argon2id and XChaCha20-Poly1305 ([#1](https://github.com/ailewang/nothings-chain-node-rust/issues/1)).
- `cargo deny check` in CI ([#3](https://github.com/ailewang/nothings-chain-node-rust/issues/3)): licences limited to the
  ones in use (`deny.toml`), crates.io as the only source, RustSec advisories, and a warning for
  duplicate crate versions. First run (2026-12-09, cargo-deny 0.22.3): advisories, bans,
  licences and sources ok.

Open:

- Coverage-guided fuzzing (`cargo fuzz`, needs the nightly toolchain, easiest on Linux).
- A reproducible build ([#4](https://github.com/ailewang/nothings-chain-node-rust/issues/4)).
- A full review of the network code (peer handling, sync, relay limits).
- A decision about majority mining power (checkpoints, a maximum reorganisation depth, merged
  mining or another proof of work). Changing the proof of work is only cheap before launch
  ([#7](https://github.com/ailewang/nothings-chain-node-rust/issues/7)).
- Signed release files ([#5](https://github.com/ailewang/nothings-chain-node-rust/issues/5)).

## Before launch

How the main network starts is written down in [FAIR-LAUNCH.md](../FAIR-LAUNCH.md): no premine,
the date announced at least four weeks ahead, everyone (the maintainer included) mining from the
same moment. Before a date is set:

- The public test network runs for weeks with several independent nodes in different places,
  through difficulty changes, splits and restarts ([#9](https://github.com/ailewang/nothings-chain-node-rust/issues/9)).
- Several seed nodes run by different people, listed in
  [contrib/seeds](../contrib/seeds/README.md).
- The final genesis, mined on the launch day with
  `mine-genesis --message "<headline of the day>"`. The current one (difficulty about 35, time
  1796723274) is provisional.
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
  above all the 1,500-payment flood, should be repeated ([#8](https://github.com/ailewang/nothings-chain-node-rust/issues/8)).
- Mining on a graphics card on a Linux server with a real card (the steps are in
  [SERVER.md](SERVER.md) but have not been run on such a server yet).

## Known gaps

- The `nothings` terminal program has no contracts yet (shared addresses, savings, swaps)
  beyond `wallet key`; Nothings Core and the library have them ([#10](https://github.com/ailewang/nothings-chain-node-rust/issues/10)).
- Pruning (deleting old nonblock files) is in the library but has no option in `nothings` or
  Nothings Core yet ([#2](https://github.com/ailewang/nothings-chain-node-rust/issues/2)).
- No checkpoints, assumed-valid nonblock or minimum chain work are set: they are taken from the
  real chain at launch (see [DESIGN.md](DESIGN.md), section 3c).
- Payment channels are possible with the policy parts but not built.
- Data folders from before 0.2.0 cannot be read (`WrongGenesis`): delete the chain folder and
  the node syncs again. Wallet words and addresses are unchanged.

All open work is in the [issues](https://github.com/ailewang/nothings-chain-node-rust/issues); small, self-contained ones are marked
`good first issue`.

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

Add `--testnet` for the public test network (port 19100), `--regtest` for a private one on this
computer (port 19000), and `--dir PATH` to choose the data folder.

| System | Data folder of `nothings` | Data folder of Nothings Core |
|---|---|---|
| Windows | `%APPDATA%\Nothings Node` | `%APPDATA%\Nothings` |
| macOS | `~/Library/Application Support/Nothings Node` | `~/Library/Application Support/Nothings` |
| Linux | `~/.nothings` | `~/.nothings` |

On a server, run `nothings node` under a service manager: it stops cleanly on a TERM signal.

`mine-genesis` mines a genesis nonblock (on a graphics card if there is one): the main
network's by default, the test network's with `--testnet`; `--message TEXT` sets the text
written into it.
