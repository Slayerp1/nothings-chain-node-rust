# Nothings

A proof-of-work chain with hybrid post-quantum signatures, written from scratch in Rust.

Every spend needs two signatures, one classical (Ed25519) and one post-quantum (ML-DSA-44).
There is no scripting language: shared wallets, time locks and swaps between chains are built
from a few fixed parts. Every peer connection is encrypted with a hybrid post-quantum key
exchange. Supply is capped at exactly 21,443,252 coins, with no premine.

> **Experimental.** The code has not been independently audited and the main network has not
> launched. Do not put real value on it yet.

## What is in this repository

| Program | What it is |
|---|---|
| `nothings` | The node, run from a terminal: wallet, miner (CPU and GPU), peer-to-peer network. For servers and desktops. |
| `nothings-core` | Nothings Core, the desktop app: node, wallet, miner and contracts in one window. |

Both are built from the same library (`src/`), which holds every consensus rule.

## Quick start

Download the archive for your system from [Releases](../../releases), or build it yourself
(current stable Rust from <https://rustup.rs>):

```
cargo build --release
```

Then:

```
nothings wallet new          # writes 24 recovery words to a private file
nothings node --mine         # run the node and mine; peers can connect on port 9000
nothings status              # from another terminal
nothings help                # every command
```

Or start `nothings-core` and follow the window. A throwaway test network with worthless coins
runs with `--regtest`.

A Linux server (static builds for x86_64 and ARM, a hardened systemd service, GPU mining):
[docs/SERVER.md](docs/SERVER.md).

## Documents

| | |
|---|---|
| [docs/WHITEPAPER.md](docs/WHITEPAPER.md) | How the system works: money, transactions, signatures, network, security |
| [docs/DESIGN.md](docs/DESIGN.md) | Engineering detail: formats, storage, mempool, P2P, every decision and its test |
| [docs/SERVER.md](docs/SERVER.md) | Running a node on a Linux server, firewall, GPU mining |
| [docs/MEMO.md](docs/MEMO.md) | Messages and small images in transactions |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Status, what is left before launch, build and test commands |
| [contrib/docker/TESTNET.md](contrib/docker/TESTNET.md) | A five-node test network in Docker |

## Layout

```
src/                 the library: consensus, storage, mempool, network, wallet, miner
src/bin/nothings/    the terminal node
src/bin/nothings-core/  the desktop app
crates/gpu/          OpenCL mining kernel (the only unsafe code, kept apart)
tests/               consensus, reorganisation, storage, network, fuzzing, scale
contrib/linux/       systemd service and installer
contrib/docker/      five-node test network
assets/              icons and fonts of the desktop app
docs/                documents listed above
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md), never in a public issue.

## License

MIT, see [LICENSE](LICENSE). The fonts in `assets/fonts` are under the SIL Open Font License
([assets/fonts/OFL-Geist.txt](assets/fonts/OFL-Geist.txt)).
