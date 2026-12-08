# How the main network will start

Nothings is an open project before its launch. There is no company, no premine, no founders'
reward and no sale. This page says how the main network is meant to start, so that anyone can
check that it started fairly.

## Rules

1. **No coins exist before the launch.** The genesis nonblock's output cannot be spent (a
   consensus rule, see [docs/WHITEPAPER.md](docs/WHITEPAPER.md)), and every coin after it comes
   from mining, open to anyone at the same time.
2. **Nobody gets a head start.** Anyone, the maintainer included, may mine from the genesis on,
   under the same rules and at the same moment; the date is public so everyone can be ready.
3. **The launch date is announced in advance**, here and in the project's discussions, at least
   four weeks ahead.
4. **The genesis is mined on the launch day**, in public, and its message is a news headline of
   that day, as Bitcoin's genesis quotes The Times of 3 January 2009. That proves no nonblock
   was mined before it. Anyone can mine it:

   ```sh
   cargo run --release --bin mine-genesis -- --message "<headline of the day>"
   ```

   The result (time, nonce, hash) goes into `src/genesis.rs` in a pull request; anyone can
   check it with `cargo test --release --lib genesis`.
5. **The release is built from that commit**, and anyone can rebuild it and compare checksums.
6. Everything else is decided in the open, in issues and pull requests.

## Before the date is set

The launch waits until the open points in [docs/ROADMAP.md](docs/ROADMAP.md) are settled, above
all:

- the public test network (`--testnet`) has run for weeks with several independent nodes, in
  different places, through difficulty changes, splits and restarts;
- there are several seed nodes run by different people ([contrib/seeds](contrib/seeds/README.md));
- the code has had review from people outside the project, the consensus rules and the
  cryptography first;
- the question of majority mining power is decided: Nothings uses SHA-256d like Bitcoin, so
  rented mining power could overwhelm a young chain;
- the wallet file can be protected with a password.

## How to take part now

- **Run a test node:** `nothings --testnet node --mine` (or `nothings-core --testnet`). Test
  coins have no value; they are there to be spent, lost and broken.
- **Keep a node online** and add it to [contrib/seeds/testnet.txt](contrib/seeds/testnet.txt).
- **Review code:** the signature code (`src/keys.rs`), the consensus rules (`src/chain.rs`,
  `src/tx.rs`, `src/policy.rs`) and the network (`src/net/`). Security problems: privately, as
  [SECURITY.md](SECURITY.md) says.
- **Pick an issue** marked `good first issue` or `help wanted`, see
  [CONTRIBUTING.md](CONTRIBUTING.md).

## Free servers

A seed or test node does not need a paid server:

- **Oracle Cloud "Always Free"**: ARM virtual machines (up to 4 cores and 24 GB in all) with a
  public IP address; the `linux-aarch64` release runs on them.
- **Google Cloud `e2-micro`**: one small machine in some US regions, with 30 GB of disk: enough
  while the test network is young (the node cannot prune old nonblocks from the command line
  yet, see [#2](https://github.com/ailewang/nothings-chain-node-rust/issues/2)).
- **A computer at home** that stays on, with the port forwarded on the router.

Free offers change; check their current terms. The install is in [docs/SERVER.md](docs/SERVER.md).
