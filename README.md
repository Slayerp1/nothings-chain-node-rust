# Nothings

Nothings is a cryptocurrency, built like Bitcoin, that is designed to stay safe when quantum
computers arrive. It is written from scratch in Rust.

> **Not launched yet.** The main network has not started, the code has not been audited by
> an outside party, and the coins have no value. Try it, test it, but do not put real money
> into it.

![Nothings Core, the desktop app: node, wallet and miner in one window](docs/images/node.png)

## What makes it different

**Every payment is signed twice.** A Bitcoin payment carries one signature. A Nothings
payment carries two signatures, made with two different methods. Both resist quantum
computers, and they are built on unrelated mathematics:

- **ML-DSA-87**: a lattice-based method standardised in 2024 by the US standards institute
  NIST (FIPS 204);
- **SLH-DSA-SHA2-256s**: a hash-based method, also a 2024 NIST standard (FIPS 205). Its
  security rests on nothing but the SHA-2 hash function, the most conservative choice there
  is.

The network accepts a payment only if **both** signatures are correct. To steal coins, an
attacker would have to break both methods at once: if a flaw is ever found in one of them,
the other still protects you. Both are at NIST's highest security level (category 5, about
256 bits). Bitcoin's signatures, by contrast, would fall to a large quantum computer.

The price is size: a payment input with its two keys and signatures is about 37 KB, against
about 0.1 KB in Bitcoin, so the chain grows faster and fees per payment are higher.

**Every connection between nodes is encrypted**, also with a classical and a quantum-safe
method together, so traffic recorded today cannot be read later either.

**No scripting language.** Shared wallets (for example 2 of 3 people must sign), savings
locked until a date, and swaps with other blockchains are built from a few fixed, tested
parts instead of a programming language. Fewer moving parts means fewer ways to break it.

**Fixed supply:** exactly 21,443,252 coins, no premine. New coins come only from mining.

A block on this chain is called a **nonblock**. It plays the same role as a block in Bitcoin.

## Compared with Bitcoin

| | Bitcoin | Nothings |
|---|---|---|
| Signatures | one per input (ECDSA or Schnorr), broken by a large quantum computer | two per input, ML-DSA-87 **and** SLH-DSA-SHA2-256s, both quantum-safe, both must be valid |
| Size of one spent input | about 0.1 KB | about 37 KB (keys and signatures) |
| Spending rules | Script, a small programming language | fixed parts: keys, *m* of *n*, hash lock, time locks |
| Supply | 21,000,000 coins, halving every 210,000 blocks | 21,443,252 coins, halving every 200,000 nonblocks |
| First reward | 50 coins | 53.60813009 coins |
| Time between blocks | 10 minutes, difficulty every 2016 blocks | the same |
| Proof of work | SHA-256d | the same |
| Block size limit | about 4 MB (weight) | 8 MB |
| Starting difficulty | 1 | about 35, so the first difficulty period cannot be rushed through in an hour |
| Known flaws (duplicate Merkle leaf, time warp, off-by-one retarget) | kept for compatibility | fixed |
| What a signature covers | no chain identity; spent amounts only with Taproot | the chain, the input, every spent amount and lock, always |
| Connections between nodes | encryption optional (BIP 324), classical only | always encrypted, classical and quantum-safe together |

The full list, with reasons, is in the [whitepaper](docs/WHITEPAPER.md), section 13.

## The programs

| Program | For whom |
|---|---|
| **Nothings Core** (`nothings-core`) | The desktop app for Windows: wallet, miner and node in one window. |
| **`nothings`** | The node for the terminal and for servers: wallet, miner on the processor or graphics card, and the connection to the network. |

## How it looks

The pictures below were taken on the private test network (`--regtest`), so the amounts are
test coins.

**First start.** Nothings Core creates a wallet or restores one from its 24 words, and offers a
password that protects the wallet on disk; with a password the app locks itself after a pause.

![First start: create a new wallet or restore one](docs/images/welcome.png)

**Sending.** Choose the speed (slow, normal or fast) or your own fee rate, add a message or a
small file (pictures are shrunk to fit), and tick "Send everything" to empty the wallet. Before
anything leaves, the app shows the address, the amount, the fee and the message, and asks you to
confirm.

![Review of a payment before it is sent](docs/images/send.png)

**Receiving.** Your address as text and as a QR code.

![Receive: address and QR code](docs/images/receive.png)

**Activity.** Every payment in and out, with mined coins marked.

![Payment history](docs/images/activity.png)

**Mining.** Mine on the processor, the graphics card or both, choose the number of threads,
and watch the speed, the nonblocks found and the estimated time to the next one.

![Mining tab](docs/images/mining.png)

**Peers.** The nodes you are connected to, their height and who called whom. You can add a
node by its address.

![Peers tab](docs/images/peers.png)

**Settings.** Language (English or Russian), theme, scale, wallet password and auto-lock, an
optional daily check for new releases on GitHub (it only opens the release page), mining on
start, incoming connections, the listen address and the data folder.

![Settings tab](docs/images/settings.png)

**Terminal node.** The same node without a window, for servers. `nothings version` shows the
signature methods; `nothings status` shows height, peers, mining and balance of the running node.

![The nothings terminal program](docs/images/terminal.png)

## Getting started

Download the files for your system from the [Releases](https://github.com/ailewang/nothings-chain-node-rust/releases) page.

**Windows:** unpack the zip and start `nothings-core.exe`. The app creates a wallet, shows you
24 words to write down, connects to the network and can mine.

**Linux server:** see [docs/SERVER.md](docs/SERVER.md). In short:

```sh
tar xzf nothings-0.3.0-linux-x86_64.tar.gz
cd nothings-0.3.0-linux-x86_64
sudo sh install.sh ./nothings
sudo nothingsctl wallet new
sudo systemctl enable --now nothings
```

**From the terminal (any system):**

```sh
nothings wallet new      # create a wallet; write down the 24 words it shows
nothings node --mine     # run the node and mine
nothings status          # in a second terminal: height, peers, balance
nothings help            # every command
```

The node accepts connections from other nodes on port 9000. Open that port in your firewall
or router if you want others to reach you; the node also works without it.

To try it with other people, add `--testnet`: the public test network, where coins are
worthless and a processor is enough to mine (`nothings --testnet node --mine`, or
`nothings-core --testnet`). To experiment alone, add `--regtest`: a private network on your
computer where nonblocks come every few seconds.

**Build it yourself** (needs Rust from <https://rustup.rs>):

```sh
cargo build --release
```

The programs appear in `target/release`.

## How to help

Nothings is an open project before its launch: no company and no premine; when the main network
starts, everyone, the maintainer included, starts mining at the same moment. It needs people to
run test nodes, review the code and pick up open work.

- Run a node on the public test network and report what breaks.
- Keep a node online and add it to the seed list: [contrib/seeds](contrib/seeds/README.md).
- Review the signatures, the consensus rules and the network code.
- Pick an issue marked [`good first issue`](https://github.com/ailewang/nothings-chain-node-rust/labels/good%20first%20issue)
  or [`help wanted`](https://github.com/ailewang/nothings-chain-node-rust/labels/help%20wanted).

How the main network will start, and what has to happen first: [FAIR-LAUNCH.md](FAIR-LAUNCH.md).
How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md).

## Documents

| Document | What you find there |
|---|---|
| [Whitepaper](docs/WHITEPAPER.md) | How Nothings works, for anyone: coins, payments, signatures, network, risks |
| [Running a server](docs/SERVER.md) | Linux install, firewall, mining on a graphics card |
| [Messages in payments](docs/MEMO.md) | Attaching text or a small picture to a payment |
| [Status](docs/ROADMAP.md) | What is finished, what is left before launch, how it was tested |
| [Design](docs/DESIGN.md) | Engineering detail for developers: formats, storage, network, every decision |
| [Fair launch](FAIR-LAUNCH.md) | How the main network will start, and how to take part now |
| [Test network in Docker](contrib/docker/TESTNET.md) | Five nodes on one computer, to watch the network at work |

## Repository layout

```
src/                     the core library: all rules of the chain, storage, network, wallet, miner
src/bin/nothings/        the terminal node
src/bin/nothings-core/   the desktop app
crates/gpu/              graphics card mining (OpenCL)
tests/                   tests: rules, chain switches, storage, network, fuzzing, load
contrib/linux/           systemd service and installer for servers
contrib/docker/          five-node test network
contrib/seeds/           seed node addresses built into the programs
contrib/release/         script that builds the release files
assets/                  icons and fonts of the desktop app
docs/                    the documents above
```

## Security

Found a vulnerability? Report it privately as described in [SECURITY.md](SECURITY.md), not in
a public issue. To contribute code, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE). The font in `assets/fonts` is under the SIL Open Font License
([assets/fonts/OFL-Geist.txt](assets/fonts/OFL-Geist.txt)); the icons are Lucide, under the ISC
license ([assets/fonts/LICENSE-lucide.txt](assets/fonts/LICENSE-lucide.txt)).
