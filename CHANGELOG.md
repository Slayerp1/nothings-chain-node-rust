# Changes

## 0.3.0 (2026-12-09)

Compatible with 0.2.0 on the network: same genesis, same chain folder, same wallet files.
The control channel changed, so update `nothings` and the running node together (a 0.2.0
`nothings status` cannot talk to a 0.3.0 node).

Fixes from an internal security review of the chain rules, storage, mempool, wallet and the
two programs (December 2026). The network code had only a partial look; an independent
review is still to come.

- Consensus and storage:
  - A nonblock or header on a branch with an invalid nonblock anywhere below it (not just
    its parent) is refused.
  - A reorganisation that fails part way keeps the valid part when that part has more work.
  - Difficulty can never reach a zero target.
  - The upgrade-vote cache is keyed by the whole deployment, so a reused vote bit does not
    inherit an old result.
  - After a failed disk write the chain refuses every further change instead of carrying on
    with a coin set that is not on disk.
  - A reindex stops on a damaged record instead of skipping it.
  - Oversized records are refused on read.
  - Files that pruning left behind are deleted at start.
- Decoding: a count read from the network or a file no longer reserves memory before the data
  is there; a 100-byte message could ask for hundreds of megabytes.
- Mempool:
  - A replacement that spends a below-floor parent no longer gets that parent dropped under
    it. That left a dangling parent, and the miner's template took the node down.
  - Ancestor, descendant and eviction checks run before the signatures, so they cannot be
    made to waste signature checks.
  - A package member below the floor needs a child that pays for it.
  - Waiting payments come back in a working order after a restart and after a
    reorganisation, parents and children together.
  - Payments the chain already confirmed are dropped.
  - The miner rebuilds its template from the chain if the pool is ever out of step with it.
- Wallet and partially signed payments:
  - A payment from a contract is signed only for that contract's coins. A partner could
    otherwise slip coins of the signer's own wallet into it.
  - Nothings Core shows every coin a payment spends and refuses one that reaches into the
    wallet.
  - Amounts and fees past the coin supply are refused, and no sum can overflow.
- Swaps in Nothings Core:
  - The chain is searched for a revealed secret from where the contract could first have
    been used, not just the last 150 nonblocks.
  - Once the secret is public the app claims a swap it receives in, and after the timeout
    it takes back a swap it paid into.
  - A secret the wallet made itself is never revealed without the owner.
  - The app refuses a swap contract that is not the plain two-way shape, and refuses refund
    times that would let the partner take both sides.
  - The refund time counts down.
  - A copied secret leaves the clipboard after 60 seconds.
- Control channel (`nothings status`, `send`...):
  - The key no longer crosses the socket. Both sides prove they hold it, a request cannot be
    replayed, and a program that takes the port of a stopped node cannot pass for it.
  - Idle connections are cut after 2 seconds.
- Files:
  - On Windows the data folder is closed to other accounts (`icacls`), as it already was on
    Linux and macOS.
  - Secret files reach the disk before they are reported saved, and address lists are
    replaced in one step.
  - Key seeds and the recovery words are wiped from memory after use.
  - Every signature is checked before it leaves the program, so a hardware fault cannot
    publish one that leaks the key.
  - `nothings wallet restore` does not leave the words on the screen.
- Network: a second connection with an honest node's nonce is closed only if it comes from
  the same address. A nonce is no proof of identity, so anyone could otherwise get an honest
  node turned away.
- Memos are shown without direction overrides or invisible characters, which could make
  "001" read as "100".
- `nothingsctl` follows `NOTHINGS_REGTEST` in `/etc/default/nothings`, like the service.

New in the wallet and in Nothings Core:

- A password on the wallet file. The file is sealed with Argon2id (64 MiB, 3 passes) and
  XChaCha20-Poly1305; old files without one keep working. `nothings wallet password` sets,
  changes or removes it, and `new`/`restore` offer one. A password sent to a running node goes
  sealed over the control channel and only for that one request.
- Nothings Core asks for the password at start, locks itself after a chosen idle time (15
  minutes by default) and on exit, and asks again before a payment and before showing the
  recovery phrase.
- Fee choice: slow (about 6 blocks), normal (about 2), fast, or a rate of your own, never below
  the relay floor. `nothings send --fee slow|normal|fast|RATE`.
- Send everything: one output, no change.
- Files in payments: a picture or a file rides in the memo (up to 32 KiB, the relay limit).
  Pictures are shrunk and recompressed to fit, other files are deflated when that helps.
  Received files are shown or saved, never opened by the app.
- An update check against this repository's GitHub releases, once a day and only after you
  agree. It only ever opens the release page; nothing is downloaded or installed.
- Notifications for incoming payments, confirmations, found blocks, swaps and warnings, and
  plainer error messages that say what to do.
- Peers: banned addresses are listed and can be unbanned.
- A calmer layout: more space, a type scale, larger tables and buttons, payment details.
- Icons from Lucide (ISC, bundled as a font in `assets/fonts`) on tabs, buttons, panel titles,
  notifications, the status bar and empty states.
- The window draws its own title bar: drag the header to move it, double click to maximise,
  its own minimise, maximise and close buttons; the edges still resize the window.
- Fixed: opening the Peers tab hung the whole app (the snapshot lock was taken twice).
- The Windows archive carries the licences of the fonts built into Nothings Core.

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
- A public test network: `--testnet` in `nothings` and Nothings Core, addresses `Ntst...`, port
  19100, difficulty from 1 so a processor can mine, two-minute nonblocks, retarget every 144.
- Seed addresses built into the programs from `contrib/seeds/<network>.txt`; anyone who keeps a
  node online can add theirs with a pull request. `--connect` skips them.
- `mine-genesis --testnet --message TEXT`, for the launch-day genesis.
- [FAIR-LAUNCH.md](FAIR-LAUNCH.md): how the main network will start (no premine, genesis mined in
  public on an announced day), and how to take part now.
