# Status, stages and how to run

## Stages

| Stage | Content | Status |
|---|---|---|
| 1 | Consensus core: integer amounts, canonical encoding, hybrid signatures, Merkle tree, PoW and retarget | done |
| 2 | Nonblock tree, chainwork, undo data, reorganisation | done |
| 3 | Disk storage, database, reindex, crash recovery, pruning, address index | done |
| 4 | Mempool and relay policy | done |
| 5 | P2P: encrypted transport, headers-first sync, discovery, abuse protection | done |
| 6 | Wallet, miner (CPU and GPU), terminal commands for a running node, desktop app | done; **public RPC (pools, explorers) missing** |
| 7 | Hardening | **in progress**, see below |
| 8 | Independent security review | not started |
| 9 | Release: frozen parameters, signed release | not started |

Rule for every stage: no consensus rule is merged without a test that fails without it.

## Stage 7: hardening

Done:
- `#![forbid(unsafe_code)]` in the chain library and in every binary. The only `unsafe` of this
  repository (OpenCL calls) is isolated in `crates/gpu`, which knows nothing about the chain.
  Dependencies contain their own `unsafe`.
- Integer overflow checks stay on in release builds.
- Mutation fuzzing of every decoder, the framed stream, the mempool file and nonblock
  acceptance (`tests/fuzz.rs`), part of `cargo test`. Long run:
  `FUZZ_ITERS=1500000 cargo test --release --test fuzz` (passed 2026-12-04 on Windows).
- `cargo audit` (2026-12-08, after updating `serde_json`): no known vulnerabilities; one "unmaintained" warning for the
  indirect dependency `proc-macro-error2`.

Open:
- Coverage-guided fuzzing (`cargo fuzz`, needs a nightly toolchain, easiest on Linux).
- `cargo deny` (licences, sources, duplicate crates) and a reproducible build.
- A password on the wallet file; file permissions for it on Windows.
- A decision about majority-hashpower attacks (checkpoints, a maximum reorganisation depth,
  merged mining or another proof of work). Changing the proof of work is only cheap before launch.
- Test of the ML-DSA code on a real AVX2 machine.

## Before launch

- At least one long-running seed node, and its address built into the software.
- A test between two machines over a real network. A five-node test network in Docker on one
  computer (splits, reorganisations, payments) is in `contrib/docker` ([TESTNET.md](../contrib/docker/TESTNET.md)).
- Final genesis. The current one (difficulty about 35, time 1796359482) is still provisional.
- Builds and GPU mining checked on macOS and Linux. Static Linux builds of the node (x86_64 and
  aarch64, musl) are made from Windows and a systemd service is in `contrib/linux`
  ([SERVER.md](SERVER.md)). The x86_64 build runs a five-node network in Docker (sync, relay,
  payments, a split and its reorganisation, restarts: 2026-12-07). On 2026-12-08 three Ubuntu
  Server 26.04 virtual machines (Hyper-V, `ufw` on) ran the release archive through
  `install.sh` and the systemd service: discovery from a single address, 1 500 payments
  relayed to all three in seconds and mined, a machine switched off hard, a node restarted
  while its peer was gone, a full reboot, and a Windows node joining them.
- A test between machines in different places over the internet (so far: Docker on one
  computer, and three Ubuntu Server 26.04 virtual machines in Hyper-V on one computer).

## Known gaps

- The `nothings` command line has no contracts (shared addresses, savings, swaps) yet beyond
  `wallet key`; Nothings Core and the library have them.
- No checkpoints, assumed-valid nonblock or minimum chain work are set: they come from the real
  chain at release (see DESIGN 3c).
- Payment channels are possible with the policy parts but not built.
- Transaction format 3 and the new genesis (2026-12-07) make older data folders unreadable
  (`WrongGenesis`); delete the chain folder to sync again. Phrases and plain addresses are
  unchanged.

## Build and test

```
cargo build --release
cargo test --release --workspace
cargo audit
```

## Run

```
nothings help                        # every command, with options
nothings wallet new                  # writes a 24-word phrase to a private file
nothings wallet new-address          # one more receiving address
nothings wallet rescan [N]           # after a restore: find coins on the first N addresses (node stopped)
nothings node --mine                 # node and CPU miner in the foreground
nothings node --mine --gpu           # mine on the graphics card (OpenCL)
nothings node --no-listen             # do not accept peers (they are accepted on 9000 by default)
nothings node --connect IP:9000      # connect to a peer
nothings status                      # from another terminal: height, peers, mining, balance
nothings send ADDRESS 1.5            # pay; shows the fee and asks first
nothings stop                        # stop the node cleanly
nothings-core                        # desktop app
```

Add `--regtest` for the throwaway test network and `--dir PATH` to choose the data folder
(default `%APPDATA%\Nothings Node` on Windows, `~/.nothings` on Linux). On a server, run
`nothings node` under a service manager: it stops cleanly on a TERM signal.

`mine-genesis` mines the mainnet genesis nonblock (GPU if present).
