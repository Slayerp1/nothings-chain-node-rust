# Nothings Chain: design

The engineering reference, for developers: formats, storage, network, and every
decision with the test that holds it. For a plain-language overview read the
[whitepaper](WHITEPAPER.md) first.

Goal: a Bitcoin-style proof-of-work node written from scratch in Rust (no
Bitcoin Core code), with Nothings' own parameters. Where Bitcoin's behaviour
is a known weakness, we deviate on purpose and say so below.

## 1. Consensus parameters

| Item | Value |
|---|---|
| Unit | 1 coin = 10^8 units, all amounts `u64` |
| Supply cap | 21 443 252 coins, exact (see WHITEPAPER, asserted by a test) |
| Nonblock time | 600 s |
| Starting difficulty | about 35 (`genesis_bits` 0x1c07506d); floor 1 (`pow_limit_bits` 0x1d00ffff) |
| Subsidy | 53.60813009 coins, halves every 200 000 nonblocks |
| Retarget | every 2016 nonblocks, clamp 4x, integer math |
| Coinbase maturity | 100 nonblocks |
| Max nonblock size | 8 MB (room for large post-quantum signatures and on-chain messages) |
| Transaction memo | up to 64 KiB of raw bytes, signed, consensus cap; relay policy default 32 KiB. A file is `\0NA1`, a flags byte (bit 0: deflate), then varint-length name, media type and note, then the data (inflated size at most 1 MiB) |
| Max transaction | 1 000 000 bytes |
| Addresses | Base58Check, 4-byte version, always `Noth...` (54 chars); testnet `Ntst...`, regtest `Nreg...` |
| Networks | mainnet (port 9000); public testnet (port 19100: mainnet rules but difficulty from 1, 2-minute nonblocks, retarget every 144); regtest (port 19000, one machine). Built-in seeds from `contrib/seeds/<network>.txt` (`src/network.rs`) |
| Network magic | 4 bytes, distinct from Bitcoin (chosen at genesis) |

## 2. Bitcoin-identical vs. deliberate deviations

Identical in spirit and format:
- SHA-256d for nonblock hash, txid and PoW; hash compared as a little-endian
  256-bit integer; compact `nBits`; SHA-256d Merkle tree.
- UTXO model, coinbase maturity, median-time-past, 2 h future limit,
  halving, 2016-nonblock retarget, longest-*work* chain selection.
- Files on disk (`nonblkNNNNN.dat`, `nonrevNNNNN.dat`, index, chainstate).
- P2P message set (`version`, `verack`, `inv`, `getdata`, `getheaders`,
  `headers`, `nonblock`, `tx`, `ping`/`pong`, `addr`).

Deliberate deviations (fixes, not accidents):
| Bitcoin | Nothings | Why |
|---|---|---|
| secp256k1 ECDSA/Schnorr, one signature | two quantum-safe signatures on every input: ML-DSA-87 and SLH-DSA-SHA2-256s; both are verified and both must be valid (section 3a) | a quantum computer breaks every elliptic curve; a flaw in one young post-quantum family leaves the other standing |
| HASH160 addresses | lock = domain-separated SHA-256 of both public keys | no RIPEMD dependency, 256-bit commitment, neither key can be swapped |
| Script language | fixed templates in a policy tree (section 3b), no script | removes the largest consensus attack surface, keeps multisig, HTLC and time locks |
| Merkle duplicate-last-node | odd node promoted, domain-separated | closes CVE-2012-2459 mutation |
| Retarget off-by-one | measured over `interval - 1` gaps | exact 10 min average |
| Time-warp possible | first nonblock of a period bound to parent time | closes time-warp attack (BIP-94 idea) |
| Header version mostly free | version below 1 refused, higher left open | room for future upgrades |
| No chain id in sigs | chain id + input index + every spent amount and lock + branch in sighash | no cross-chain replay, no lying to an offline signer about the fee |
| Relative locks by script | `older` field of a branch, in nonblocks | same use (vaults, channels) without sequence numbers |
| Variable-length ints in many places | one canonical varint, strict decode | one encoding per object |

## 3. Data formats (all binary, little-endian, canonical)

- Header, 84 bytes: version u32, prev 32, merkle 32, time u64, bits u32, nonce u32.
- Transaction: version, varint inputs, varint outputs, lock_time.
- Nonblock: header + varint tx count + transactions.
- Reader rejects non-minimal varints, trailing bytes and counts that cannot fit
  the remaining bytes. JSON exists only in RPC/REST, never in consensus or storage.

## 3a. Signatures: hybrid ML-DSA-87 + SLH-DSA-SHA2-256s (consensus version 3)

- **Both must verify.** An input carries an ML-DSA-87 key and signature (FIPS 204, lattices) and
  an SLH-DSA-SHA2-256s key and signature (FIPS 205, hash-based) over the same hash. Both resist
  quantum computers and they rest on unrelated assumptions, so a break of one family (a new
  lattice attack, or a flaw in one implementation) is not enough to spend. Both are at NIST
  security category 5. There is no classical (elliptic-curve) half any more: it protected only
  against a flaw in ML-DSA, which SLH-DSA now covers while also resisting quantum computers.
  (Version 2, Ed25519 + ML-DSA-44, was never launched.)
- **The lock commits to both keys** (`sha256("nothings/lock/v3" || mldsa_pk || slh_pk)`), so an
  attacker cannot swap either half for their own and keep the lock. Addresses, UTXO entries and
  undo data keep their 32-byte lock format.
- **Canonical form.** Key 2 656 bytes (2 592 + 64), signature 34 419 bytes (4 627 + 29 792), exact
  lengths enforced at decode and in `check()` before any cryptography; a coinbase has its own
  single form (32-byte height field, no signature). Lock is compared before signatures; the
  verifier checks the cheaper ML-DSA half first. Context string `nothings/tx/v3` for both schemes.
  Both sign deterministically (ML-DSA with zero randomness, SLH-DSA in its deterministic variant),
  so a txid is stable under re-signing. Key seeds come from the wallet's 32-byte secret through
  domain-separated SHA-256 (`nothings/key-seed/ml-dsa-87/v3`, and three for SLH-DSA's SK.seed,
  SK.prf and PK.seed).
- **Cost:** a 1-input 2-output transaction is about 37.2 KB (it was about 250 bytes in Bitcoin's
  format). At the floor of 10 units per kB that is about 372 units (0.0000037 coin). To keep room
  for this, `max_nonblock_bytes` is 8 MB (about 215 such transactions, one every ~3 s at 10-minute
  nonblocks) and `MAX_TX_BYTES` is 1 000 000 (about 27 inputs, or a 15-of-15 shared address). The
  dust limit scales with input size automatically.
- **Speed** (release, Intel Core i5-14600KF): keys from a seed about 19 ms; signing about 0.38 s
  (SLH-DSA dominates), so `Wallet::sign_pst` signs plain inputs on every core; verifying about
  0.6 ms per input, a full nonblock of about 215 inputs about 0.13 s serial, less with the parallel
  verifier.
- **Verified:** known-answer vector pinned (bytes agree between the runtime-selected and portable
  ML-DSA backends); every flipped byte in a spread across both signatures, including the ML-DSA
  hint tail and the SLH-DSA ends, is rejected; ML-DSA-only and SLH-DSA-only forgeries are
  rejected; a swapped SLH-DSA key with a valid signature pair is refused by the lock.
- **Independent check:** `tests/mldsa_crosscheck.rs` derives the same ML-DSA-87 keys with
  RustCrypto's `ml-dsa` (a separate implementation of FIPS 204) and requires byte-identical public
  keys and deterministic signatures for 12 seeds, plus verification of each other's signatures.
  SLH-DSA (`fips205` 0.5.0) is checked against NIST's ACVP vectors by its own test suite; there is
  no second SLH-DSA implementation in this repository yet.
- **Limits:** neither library (libcrux-ml-dsa 0.0.12, fips205 0.5.0) is independently audited.
  Clients (apps, wallets) must speak the new format. Data directories from before this change
  fail with `WrongGenesis` (the genesis changed with the format).

## 3b. Spending policies, sighash v3 (transaction version 3)

- **Input form.** `TxIn { prevout, unlock }` with three kinds, one byte on the wire: `0` coinbase
  (null prevout only, 32-byte height field), `1` key (hybrid public key and signature, exact
  lengths), `2` policy. Sizes are exact and checked in `check()` before any cryptography.
- **Branch** (`src/policy.rs`): `threshold` of 1..=15 `keys` (hybrid, strictly ascending, so one
  encoding per set), optional `hashlock` (SHA-256 of a 32-byte secret), `after` (absolute: a
  height below 500 000 000, else a Unix time checked against the parent's median time past),
  `older` (relative, in nonblocks since the coin was created, at most 105 120). Leaf hash
  `sha256("nothings/policy/branch/v1" || encoding)`.
- **Tree.** Up to 16 branches; node `sha256("nothings/policy/node/v1" || sorted pair)`, an odd
  node is promoted; path at most 4 hashes; lock `sha256("nothings/policy/lock/v1" || root)`.
  Plain addresses use the v3 key lock (`nothings/lock/v3`); addresses from before 0.2.0 are
  different and not valid on this chain.
- **Policy input** carries the branch, its path, exactly `threshold` signatures as
  `(key index, signature)` in ascending index order, and the secret if and only if the branch has
  a hash lock. Consensus order: the claimed lock must equal the coin's (`WrongLock`), the secret
  must hash right (`BadPreimage`), the time locks must be reached (`TimeLocked`), then signatures.
- **Sighash v3** = `sha256d("nothings/sighash/v3" || chain_id || input index || body without
  unlocks || sha256d(amount || lock of every input) || branch hash of this input)` (zeros for a key
  input). Every signature commits to all spent amounts, so a partially signed transaction shows
  its true fee and a lie about an amount yields signatures the network refuses; and to the
  branch, so a signature cannot be moved to another branch with the same key.
- **Transaction lock_time** below 500 000 000 is a height, otherwise a Unix time against the
  median time past of the parent, as in BIP 113.
- **Mempool.** Same checks against the next nonblock (an unconfirmed parent counts as created in
  it); after a reorganisation every waiting transaction's finality and time locks are checked
  again and those that no longer hold are dropped.
- **Partially signed transactions** (`src/pst.rs`): the transaction plus the amount of every
  spent coin, format `NPST` v1, carried as text `nothings-pst1:<base64url + 4-byte checksum>`
  (`src/armor.rs`, also used for keys `nothings-key1:` and policies `nothings-policy1:`). `merge`
  refuses a copy of another payment, other amounts or a bad signature; `finish` checks
  everything again before the transaction leaves.
- **Tests:** `tests/contracts.rs` (2 of 3, HTLC claim and refund, wrong secret, wrong branch,
  relative and absolute locks, time-based lock_time, mempool and a reorganisation that makes a
  coin younger, checkpoints, version-bit votes, assumed-valid, three wallets passing text); breaking
  the time-lock or secret check fails them.

## 3c. Upgrades, checkpoints, assumed-valid

- **Version bits** (BIP 9, by height): `Params::deployments` lists `{name, bit, start, timeout,
  threshold}`; a header version with top bits `001` signals with bit `n`. States per retarget
  period: Defined, Started, LockedIn (threshold reached in one period), Active (the period after),
  Failed (timeout). Cached per period. The miner sets the bits of every deployment being voted on
  (`Chain::next_version`). `Chain::unknown_votes` counts votes for bits this build does not
  know; the desktop app warns when more than 50 of the last 100 nonblocks have one. No deployment
  is defined yet.
- **Checkpoints** (`Params::checkpoints`): a nonblock or header at a checkpoint height must have
  its hash, and once the node has the checkpoint no branch may fork below it.
- **Assumed-valid** (`Params::assume_valid`): headers on a checked chain leading to that hash are
  marked, and their nonblocks skip signature checks only; every other rule still runs.
- **Minimum chain work** stays 0: raising it without checkpoints would let a node refuse the real
  chain while syncing. Set all three together, from the real chain, at release.

## 4. Storage layout (Bitcoin-style, no JSON, long-chain ready) - implemented

```text
<datadir>/
  node.lock                    exclusive lock, one node per datadir
  chainstate.redb              one atomic DB: header index, UTXO set, best tip, prune horizon
  nonblocks/
    xor.dat                    8-byte obfuscation key, random, created once
    nonblk00000.dat            [magic 4][len u32][nonblock bytes], append-only
    nonrev00000.dat            [magic 4][len u32][undo bytes][sha256d 32], append-only
```

- **Memory holds headers only.** Nonblock bodies, undo data and UTXO entries
  are read on demand through three byte-budgeted LRU caches (defaults 64, 32
  and 128 MiB). Opening reads no bodies; extending the tip needs only headers; a
  reorg reads just the disconnected nonblocks, and everything it needs is
  loaded before the first change, so a bad record cannot leave a half-switched
  chain.
- **XOR obfuscation** (like recent Bitcoin Core): files are XORed with the
  8-byte key by absolute file position. It is not encryption; it stops
  antivirus scanners and accidental parsers from tripping over arbitrary
  on-chain bytes. A directory created without a key stays unobfuscated.
- **Pruning** (`prune_keep = Some(n)`, n >= 2 * coinbase_maturity): whole files
  are deleted once every nonblock (and undo record) in them is deeper than `n`
  below the tip. Headers, the UTXO set and the recent nonblocks stay. The
  horizon is committed to the database first and files are deleted after, so a
  crash never leaves the index pointing at missing data. Reorgs deeper than the
  horizon are refused (`TooDeep`) and leave the chain untouched. A pruned
  directory cannot be `reindex`ed (resync instead).
- Write order for every accepted nonblock: append data and undo (fsync), then
  ONE database commit (index records, UTXO diff, best tip, horizon). A crash
  before the commit leaves unreferenced bytes at the end of the files and the
  database still describes a real chain state. Torn tails are skipped.
- Integrity: every read is checked (nonblock must hash to its key, match the
  stored header and Merkle root; undo against its sha256d). On open the newest
  `verify_recent` (288) nonblocks are re-verified; `verify_all()` audits
  everything still on disk. Corruption is reported (`Corrupt`), never ignored.
- `PersistentChain::reindex` rebuilds the database from `nonblk*.dat`, one
  nonblock at a time (constant memory), and produces the identical state. It is
  non-destructive: the new database and new undo files are built beside the old
  ones (commits batched, one fsync at the end) and swapped in only on success;
  a wrong genesis or any error leaves the old state intact. The scanner
  resynchronises on the next magic after garbage, as Bitcoin does.
- Torn writes: if the last data file does not end on a record boundary, the node
  starts a new file instead of appending behind the garbage. `xor.dat` is
  fsynced (with its directory) before any data is written.
- Single process per datadir (`node.lock`); a different genesis is refused.
- I/O errors are not consensus verdicts: a missing or corrupt body fails the
  reorg before anything changes and never marks a nonblock invalid.
- **The tree is on disk.** Every nonblock's tree entry (previous hash, time,
  bits, height, 32-byte cumulative work, invalid flag) lives in the database
  index record; the chain asks for entries on demand (record cache first, then
  the database) and keeps in RAM only the tip's entry and the list of active
  chain hashes, 32 bytes per nonblock. The active chain is also stored as a
  height -> hash table, so opening reads one sequential table instead of
  scanning and sorting the whole index; per-file height maxima, the nonblock
  count and the UTXO count are committed in the same transaction. Accepting a
  nonblock costs the same number of entry reads at height 100 and at height
  2 000 (tested with a counting backing, so there is no hidden O(chain) walk).
- **Redundant structure is audited.** Because the active table and the stored
  work are now read from disk and trusted at open (only the newest 64 links are
  spot-checked), `verify_all()` starts with `audit_chain()`: the table equals
  the in-memory list, heights are contiguous, every link points at its
  predecessor, every header hashes to its key, the work in each record equals
  the work recomputed from the headers, and the record count matches. Tested by
  corrupting a deep active row and a stored work value directly in the
  database. `PersistentChain::check_database(dir)` runs redb's own page
  checksum verification on a directory no node is using.
- **Missing data is not a verdict.** A missing or inconsistent stored entry or
  body during a reorg rolls the chain back and is reported as a fatal storage
  error, never as "this nonblock is invalid" (tested with a backing that
  forgets an entry mid-reorg).
- **Measured at 1 000 000 nonblocks** (regtest, empty nonblocks, release build,
  one machine, fresh process; previously the in-memory tree needed 634 MB):

  | redb cache | open | resident after open | full audit (`verify_all`) | resident after audit |
  |---|---|---|---|---|
  | 4 MiB | 0.12 s | 40 MB (42 B per nonblock) | 28 s | 160 MB |
  | 64 MiB (default) | 0.07 s | 99 MB | 34 s | 216 MB, peak 254 MB |

  "After open" is the idle figure. Under load the configured budgets add up:
  nonblock cache 64 MiB, undo 32 MiB, UTXO 128 MiB, records 16 MiB, redb 64 MiB,
  so plan for roughly 300 MiB plus 32 bytes per nonblock at the defaults, and
  lower the budgets to trade speed for memory. RAM still grows 32 bytes per
  nonblock (32 MB per 19 years at one nonblock per 10 minutes). Opening used to
  read the whole last data file into memory (up to 128 MiB); it now streams
  over record headers. Reindex still reads one data file at a time into memory
  and keeps a 56-byte-per-nonblock scan list.
- **Batched input fetch.** Before validating a nonblock, every input that is not
  already in the overlay or cache is fetched in ONE database read and the
  nonblock then validates from memory (tested: 12 old inputs, 1 read).
- **Parallel signature verification.** Signatures are queued during validation
  and checked together, spread over up to 16 threads once there are 32 or more
  (both halves of each, verdict identical to a serial pass; a bad signature is
  reported after the structural checks). Tested with 50 signatures and one
  forged in the middle.
- **Writers and group commit.** Consensus state changes are inherently serial
  (every nonblock builds on the previous state, as in Bitcoin), so there is one
  writer by design; what can be parallel (signatures) is, and what is slow
  (fsync) is amortised: `accept_nonblocks` validates a batch, fsyncs the touched
  files once and commits the database once. A crash between the data fsync and
  the database commit leaves the previous committed state (tested by restoring
  the old database file after a batch: state, audit, replay of the same batch
  and `reindex` all agree with a one-by-one reference).
  Readers: inside the storage layer no lock is held across a disk read, but
  `accept_nonblock(s)` takes `&mut PersistentChain`, so sharing the chain behind
  one lock would make readers wait out whole writes (fsync included).
  `PersistentChain::reader()` therefore returns a `ChainReader` (`Clone + Send +
  Sync`) that goes straight to the storage layer and does not wait for the
  writer or for any chain lock (it takes only short cache locks and database
  snapshots). Each call sees the then-latest commit: `best_hash` followed by
  `hash_at` can straddle a reorganisation. For several consistent reads use
  `ChainReader::snapshot()`, which holds one database snapshot (tested: 25
  reorganisations while a reader checked tip row, ancestry and the absence of
  rows above the tip on every snapshot). `best_hash`, `hash_at`, `utxo` and
  snapshots reflect committed state only; `entry` and `nonblock` on the reader
  may also return nonblocks accepted but not yet committed. Tested: thousands of
  reads, all consistent, while the writer committed 3 000 nonblocks. Keep
  batches to a few thousand nonblocks to bound write-side latency. The record
  cache is guarded by a generation counter so a slow reader cannot cache a
  record that a commit already replaced.
- Measured (regtest, empty nonblocks, release build, one machine): 20 000
  nonblocks stored in 1.4 s with 41 commits (252 s with one fsync'd commit per
  nonblock, which is still what `accept_nonblock` does for live nonblocks);
  reopen 25 ms; `verify_all` 0.4 s; `reindex` 1.2 s. At 1 000 000 nonblocks
  (generated and stored in 251 s in one process, 857 MB on disk): fresh-process
  open with zero body or UTXO reads, numbers in the table above. `chainstate.redb` is larger
  after big batched transactions (17 MB vs 9 MB at 20 000); compaction is a
  possible later step. Real nonblocks with transactions are larger and the UTXO
  set stayed fully cached in these runs, so treat the numbers as a floor; cache
  budget behaviour is covered by tests instead.
- Known limits: a UTXO miss on a single-input lookup is still its own read
  transaction; RAM grows by 32 bytes per nonblock; one writer by design
  (consensus state is serial; group commit and `ChainReader` are the
  mitigations); a full audit of a million-nonblock chain takes about half a
  minute;
  signature batch
  verification (one multi-scalar check) is not used because `verify_strict`
  semantics are kept.

## 5. Chain state machine

- Nonblock tree (all known headers) with `chainwork = sum(2^256 / (target + 1))`.
- Active chain = most cumulative work. Connect/disconnect nonblocks with undo data
  so reorgs are exact; test deep reorgs and double-spend across a reorg.
- Header-first validation: cheap header checks (PoW, bits, time) before
  downloading or storing a nonblock body; orphan pool is bounded.
- Invalid nonblocks are marked `invalid` persistently so they are not re-validated.

## 6. Mempool and policy (stage 4, implemented in `src/mempool.rs`)

Policy, not consensus: all of it can change without a fork.

- **Admission**: full validation against the active chain and the mempool
  (inputs exist or are in the mempool, maturity at the next height, lock matches
  the key, `lock_time` final), then the fee floor, then signatures (the
  expensive check comes last, so cheap spam never reaches it).
- **Fee floor** 10 units per kB (a typical 4 kB transfer costs 0.0000004 coin).
  **Dust**: outputs below 118 units are refused (they would cost more to spend
  than they hold). **Relay limits**: transaction 200 000 bytes, memo 32 KiB
  (consensus allows 64 KiB; see `docs/MEMO.md`).
- **Replace-by-fee is on** (owner decision, `MempoolConfig::rbf`): any mempool
  transaction can be replaced. A transaction that spends an output a mempool
  transaction already spends replaces it, and everything depending on it, if it
  (1) pays a strictly higher fee rate than every transaction it directly
  conflicts with, (2) pays at least the total fee of everything it displaces
  plus the price of its own bytes at the floor rate (so replacements cannot be
  used to spam for free), (3) displaces at most 100 transactions, and (4) does
  not spend an output of anything it replaces. With `rbf` off a conflict is
  refused (`Conflict`). Each rule has its own error and test; the displaced
  bytes count as freed when the pool is full. Note this is "full" RBF: senders
  cannot opt out, so zero-confirmation payments are never safe.
- **Unconfirmed chains** limited to 25 ancestors and 25 descendants (both
  limits tested: a chain for ancestors, one parent with many children for
  descendants).
- **Automatic fees**: `estimate_fee_rate(target)` is the floor while everything
  waiting fits in `target` nonblocks, otherwise one unit per kB above the
  marginal transaction at that capacity. No hand-set multipliers.
- **Memory budget** (64 MiB): the lowest fee rates are evicted first (with their
  descendants); a newcomer that is not richer per byte than everything it would
  displace is refused (`MempoolFull`). Eviction is planned before anything is
  touched and never removes an ancestor of the newcomer.
- **Chain changes**: `apply_changes` takes the feed from
  `PersistentChain::drain_changes()` (or `AppliedChange::from_events`) and looks
  at where the chain ended up, not at event order: transactions of nonblocks
  that are no longer active come back (oldest first) and are linked to children
  already waiting; those of active nonblocks are removed with their conflicts;
  whatever is invalid on the new chain (inputs gone, coinbase no longer mature)
  is dropped. A nonblock connected and rolled back inside one feed leaves no
  trace. The feed is bounded (10 000 entries): if nobody drains it, it collapses
  into one `Resync`, which makes the mempool re-check every entry (transactions
  of rolled-back nonblocks are then not given back).
- **Templates with child-pays-for-parent**: `template_for_next()` (or
  `template(max_bytes)`) judges each transaction together with its not-yet-chosen
  ancestors (the ancestor-package fee rate) and takes whole packages, parents
  first, best rate first, re-pricing descendants as their ancestors go in. A rich
  child therefore pulls a cheap parent into a nonblock (tested: package rate 137
  beats an independent transaction at 55, while the parent alone loses to it).
  The coinbase may claim subsidy plus `fees`.
- **Dry run before mining**: `Chain::dry_run(candidate, now)` checks a candidate
  nonblock WITHOUT proof of work and without changing anything (header bits and
  time rules, structure, every transaction and signature, the coinbase value).
  A miner must call it on a template before spending work; tested with a greedy
  coinbase, a forged signature and a stale tip.
- **Scalable internals**: entries are indexed by fee rate, so eviction walks from
  the cheap end, the fee estimate from the rich end, and a template looks only at
  the best-paying part of the pool (about twice what fits). Measured (release,
  one machine, 90 000 transactions, 16 MB): accepting all of them 7.3 s
  including signature checks; `estimate_fee_rate` 1.3 ms; a template of 21 846
  transactions / 4 MB 38 ms; 1 000 accepts into a full pool, each evicting, 80 ms.
  `expire` and the post-reorganisation re-check still scan the whole pool, but
  they run rarely, not per transaction.
- **Expiry** after 14 days; **persistence** in a checksummed file replaced
  atomically (`save`/`load`); on load every transaction is validated again, so
  stale ones disappear and a damaged file is only ignored (it is a cache).
- Coinbase maturity after a reorganisation: a branch with fewer nonblocks can
  carry more work (difficulty rises on fast nonblocks), which lowers the tip and
  makes a coinbase that was mature immature again; such transactions are dropped
  (tested with a real shorter-but-heavier branch).
- Known limits: eviction judges individual fee rate, so a cheap parent with a
  rich child can be evicted before an unrelated mid-priced transaction; no
  package relay (a parent below the fee floor cannot enter, even with a rich
  child); per-peer rate limits live in the network layer (section 7).

## 7. P2P (stage 5, implemented in `src/net/`)

- **Framing** (`wire.rs`): `magic(4) | command(12) | length u32 | checksum(4) |
  payload`, checksum = first 4 bytes of sha256d(payload). The magic and command
  are checked as soon as the 24-byte header arrives and the length against a
  per-command maximum before one payload byte is buffered (a "100 MB ping" is
  refused from its header). Decoding is strict: canonical varints, no trailing
  bytes, item counts that must fit the payload, inventory capped at 5 000, headers
  at 2 000, locators at 64. The reader is incremental, so a socket timeout in the
  middle of a frame loses nothing.
- **Messages**: `version`, `verack`, `ping`, `pong`, `inv`, `getdata`, `notfound`,
  `getheaders`, `headers`, `tx`, `nonblock`, `getaddr`, `addr`. A version (protocol 2)
  carries protocol, time, nonce, genesis hash, height, the port the sender accepts peers
  on (0 = none), whether it wants transactions and addresses on this connection, the
  address it sees the receiver at, and a user agent. A peer that dials us with a
  listening port is added to the address book as its connection's IP with that port
  (an address it cannot claim for someone else) and passed on to two peers. Nodes
  of protocol 1 cannot talk to protocol 2.
- **Encrypted, post-quantum transport** (`secure.rs`, `pq.rs`): every connection
  starts with a Noise `XXhfs` handshake (X25519 plus an ML-KEM-1024 exchange,
  ChaCha20-Poly1305, BLAKE2s, network magic in the prologue) before any protocol
  byte. The initiator sends an ML-KEM public key, the responder encapsulates a
  secret to it, and that secret is mixed into the handshake's chaining key, so
  the session keys depend on both X25519 and ML-KEM: recorded traffic stays
  unreadable unless an attacker breaks both ("harvest now, decrypt later" is
  covered). ML-KEM-1024 is FIPS 203 from `libcrux-ml-kem` (developed with formal
  verification; version 0.0.12, pinned to exactly that version because the
  crate is pre-1.0). The hybrid pattern (Noise `hfs`) is a Noise draft
  extension and `snow` only names the old pre-standard Kyber slot, so ML-KEM is
  plugged into it through a custom resolver: this transport interoperates only
  with itself, not with other Noise or TLS software (checked: key validation per
  FIPS 203, implicit rejection of tampered ciphertexts). Records are `len | ciphertext` with
  per-direction counters (a replayed, dropped or reordered record fails
  authentication). Tested: round trips both ways, 300 kB payloads split across
  records, another network or a plain-Noise peer is refused (no downgrade),
  tampering and replay are detected, and a recording relay between two real
  nodes sees no network magic, command name or genesis hash. A test flips ONE bit
  of the KEM secret at one end and the handshake fails, which shows the ML-KEM
  output really feeds the session keys; random garbage after a real handshake and
  mutated or random frames of every command never panic a parser.
  **It does NOT authenticate the other end.** Noise XX exchanges static keys but
  nothing makes a node trust a key the first time it sees it, so an attacker on
  the path from the first byte can run one handshake with each side and relay
  between them. This is tested, not assumed: two nodes sync through such a relay
  and the key one of them sees is the relay's. The defence is pinning: a node
  compares the static key after the handshake and drops (without a ban) on
  mismatch, for peers configured with a pinned key and for the anchors, whose key
  from the last run is stored with them; the same attack through a pinned dial
  fails (tested). Keys are persistent only if the operator keeps the identity file
  (`Identity::load_or_create`, mode 0600); a node that is not given one makes a new
  identity at every start. Everything not pinned is trust on first use at best.
  Against an attacker with a quantum computer on the path DURING the handshake,
  not even pinning helps: the static keys are X25519, and post-quantum
  authentication would need post-quantum signatures, which Noise does not offer.
- **Handshake**: both sides send `version`; a peer on another genesis, another
  protocol version or with our own nonce (we dialled ourselves) or a nonce we
  already have is simply dropped; before the handshake completes anything other
  than `version`/`verack` is a ban; no handshake within 10 s is a drop.
- **Sync, headers first**: ask `getheaders` from a locator (tip, tip-1, tip-2,
  tip-4, ... genesis); every header passes every header rule IN CONTEXT before we
  queue its body (`Chain::check_headers`: linking, the exact required bits across
  retargets, proof of work, version, median time past, future limit, time-warp),
  with headers not stored yet kept per peer (up to 6 000) so the next batch is
  checked against them; bodies are fetched only when the chain of headers reaches
  the **anti-DoS work floor** (see below); bodies are fetched 64 at a time and connected in group commits through
  `accept_nonblocks`; full validation happens on every body. Orphans trigger a
  new `getheaders`. Tested: a fresh node downloads 2 150 nonblocks (two header
  batches) from a peer in about 4 s, and a node on a lighter branch switches to a
  heavier one.
- **Anti-DoS work floor** (as in Bitcoin Core): a nonblock whose branch has less
  cumulative work than the tip less 144 nonblocks at the tip's difficulty (and
  never less than `Params::min_chain_work`, to be raised at each release) is
  refused with `LowWork` before any other check and nothing is written, unless a
  checked chain of headers that reaches the floor leads through it
  (`Chain::approve`). Without it, anyone could fork from an early height at the
  old easy difficulty (about one GPU-minute per nonblock) and fill every node's
  disk with 8 MB nonblocks. A weak branch is not proof of cheating: it costs a
  pushing peer only the unsolicited-data penalty. A reindex replays without the
  floor (that data was accepted once). Tested: weak headers fetch nothing, a pushed
  weak body is not stored, a 150-deep but heavier branch still wins through its
  headers, and headers with the wrong bits get the sender banned before any body
  is asked for.
- **Relay**: transactions go through the mempool (`inv` -> `getdata` -> `tx`) and
  are announced to peers that do not know them; a new peer is told what waits in
  the mempool; new tips are announced with `inv` and the mempool follows every
  chain change. Requests for old data are answered from a `ChainReader`, so they
  never wait for the chain lock.
- **Protection** (`guard.rs`, all by socket IP, nothing a peer claims is trusted):
  misbehaviour score with a ban at 100 (provably invalid nonblock, malformed or
  oversized frame, bad magic or checksum, handshake violation: 100 at once;
  invalid transaction 20; useless headers 20; rate overrun 20; benign outcomes
  like a low fee, a duplicate or an unknown parent cost nothing); 24-hour bans by
  IP; per-peer token buckets for messages and bytes; connection limits (115
  inbound, 8 ordinary outbound plus 2 nonblocks-only, 4 per address by default:
  Bitcoin Core's 125 in all); keep-alive pings and an idle timeout.
- **Rate budgets charge only what a peer pushes unasked.** Answers to our own
  requests (a requested body, transaction or headers) are free, because they are
  bounded by what we chose to ask for. The first version charged them too, and a
  syncing node banned the honest peer that was feeding it a chain at full speed;
  the 2 150-nonblock test caught it.
- **The sending side is protected too** (each item has a test, with 60 KB-memo
  "fat" nonblocks): `getheaders` is answered from the index records, so 200
  headers cost no body reads however big the nonblocks are; what we send back is
  charged to a per-peer byte budget (default 64 MiB burst, 8 MiB/s), so a tiny
  request cannot become unlimited bandwidth; every peer has its own writer task
  behind a bounded queue (32 MiB, 1 024 messages), so sending never blocks the
  caller, a peer that requests bodies and never reads stalls nothing else (a
  stalled write times out and the peer is dropped), and no socket write can
  happen under the chain or mempool lock.
- **Requests expire.** Requested bodies are timed (120 s default): a peer that
  withholds one is dropped, without a ban, after what did arrive is connected;
  outstanding transaction requests are capped at 1 000 and time out silently.
  Pongs do refresh the idle timeout (an honest peer on a quiet chain only
  answers pings), so stalling is caught by request expiry, not by idleness.
- **Unasked-for nonblocks** must carry real work: a hash that meets the header's
  own target is not enough, the target may be no easier than the network allows
  (else ban), and an unasked-for nonblock that does not connect costs points.
- **Admission is race-free**: the accept loop reserves the inbound and per-IP
  slot before any task exists (tested with 500 connections in a tight loop
  against a limit of 8).
- **Peer discovery and the address book** (`addrman.rs`, `node.rs`): `getaddr` /
  `addr` messages (at most 1 000 addresses each); a node keeps `target_outbound`
  connections by itself, picking from its book: anchors first (the outbound peers
  of the last run, saved at shutdown), then random picks, never two outbound
  peers in one network group (/16), never an address it already has, is dialling
  or has banned. Seeds, a manual list and an optional `advertise` address (sent
  to every new peer; a node never stores its own address) bootstrap it. The book
  is saved every minute and at shutdown (checksummed).
- **Address-book poisoning resistance** (the address-book part of eclipse defence), with Bitcoin's proportions: a `new` table (1024 buckets
  x 64 slots) for addresses only heard about and a `tried` table (256 x 64) that
  an address enters ONLY after a completed handshake; a secret per-node key
  decides every bucket and slot, so nobody can aim at one; all addresses learned
  from one source group can reach only 64 of the 1024 `new` buckets (at most 4 096
  of 65 536 slots, 6%); a newcomer never evicts a live entry, only clearly dead
  ones make room. Tested: 3 000 honest addresses, then 200 000 announced from a
  single /16: every honest address survived and the attacker held at most its
  6% share; layouts differ per key; `tried` cannot be reached by announcing;
  selection never repeats a group; a dead address is not handed out; the book
  and the anchors survive a restart; flooding `addr` is rate-limited and banned.
  `getaddr` is answered once per connection, only to peers that dialled us, with
  at most 23% of the book (but always up to 10 addresses so a young network can
  still discover itself). Found by the integration test and fixed: an established
  dial was counted twice by the outbound manager, so a node stopped at one
  connection instead of its target.
- **Scaling.** The node runs on tokio: each connection is an async task (reader loop
  plus a writer task), so a peer costs kilobytes, not a thread. Cheap messages are
  handled inline; anything touching the chain/mempool locks or the disk runs in
  `block_in_place`. Measured on one machine (release build, clients and node in the
  same process, `tests/scale.rs`): **1 000 peers connected (post-quantum Noise
  handshakes included) in 0.17 s, a new nonblock announced to all of them in 14 ms,
  10 process threads in total, 35 MiB resident.** 200 peers run in the normal test
  suite. 3 000 simultaneous connects from one test process were reset by the OS even with
  a 4 096 accept backlog requested (the kernel caps it; on this Mac `kern.ipc.somaxconn`
  is the limit); the cause was not pursued further, so 1 000 is the verified figure, not a limit.
  The thread count is the idle figure: `block_in_place` can grow it toward the blocking cap (64 by default) under load.
  A real network has latency, slow peers and busier peers than this loopback test.
- **Connections as in Bitcoin Core** (each with a test in `tests/net.rs`):
  - *Listening is the default.* `nothings node` accepts peers on 0.0.0.0:9000 (testnet
    19100, regtest 19000) unless `--no-listen`; Nothings Core does the same unless switched off.
    A network where only a few servers accept connections is easy to cut off.
  - *Nonblocks-only connections.* Besides the 8 ordinary outbound peers a node keeps 2
    outbound connections that carry nonblocks and nothing else (`relay = false` in the
    version message: no transactions, no addresses either way). Nobody can learn from
    them where a transaction came from, so they are hard to find and take over, and
    they keep the node on the real chain if every ordinary peer is hostile. The two
    anchors saved at shutdown are taken from these and redialled as such. They are opened
    only once the node has an ordinary peer, and if every ordinary peer goes away one of
    them is redialled as an ordinary peer after a minute: found on three Ubuntu virtual
    machines, where a restarted node whose saved anchor was switched off reached the only
    node left as nonblocks-only and so heard of no transaction (both cases have a test).
  - *The outside address comes from the peers we dial.* Each side puts the address it
    sees the connection come from in its version message (`seen_ip`, Bitcoin's
    `addr_recv`). A node behind a home router learns its outside address this way and
    announces it (with its listening port) once two outbound peers from different
    network groups agree. When the provider changes the address, the old connections
    break and the new ones report the new address, so a dynamic IP needs nothing else.
    Inbound peers cannot set it (anyone can dial in and lie); an address set with
    `advertise` is never replaced.
  - *Port mapping.* Not done. Bitcoin Core 29 removed UPnP after a series of bugs in
    its UPnP library, and Core 30 maps the port with PCP/NAT-PMP by default. Here the
    user forwards the port on the router (or runs a server); a node that cannot be
    reached still works fully, it only does not take inbound peers.
  - *Windows binds the listening port exclusively* (no `SO_REUSEADDR` there, where it
    would let another program bind the same port and take our connections).
  - *The connection manager holds up on a slow machine* (found by CI on small runners,
    reproduced by running the network tests on one processor core, each fix tested):
    a dial is recorded before its task starts, so the next round of the manager never
    dials a second peer for the same slot or the same address twice; a peer the manager
    has just closed is no longer counted, so it never closes a good one in its place; and
    an address tried in the last ten minutes is offered last rather than never (as in
    Bitcoin Core), skipping addresses that are connected or being dialled, so one slow
    handshake cannot leave a small network's node short of peers.
- **Eclipse defences, each with a test.** Inbound eviction: when the node is full,
  4 peers from distinct network groups are kept first, in an order set by a secret
  per-node key; then the 8 longest-connected and the 4 most recent nonblock and 4
  most recent transaction providers; of the rest, the youngest peer of the most
  crowded /16 goes (`choose_eviction`). Stale tip: if no nonblock arrives for `stale_tip_after` (30
  min) one extra outbound peer is tried, and when the tip moves again the outbound
  peer that has delivered the least is dropped (manually added peers are never
  rotated). Feelers: every 2 min one never-tried address is dialled, handshaken and
  hung up, which promotes it to `tried` without using an outbound slot. DNS seeds
  (`dns_seeds`) are consulted only when the book holds fewer than 16 addresses.
- **Limits of those defences.** A connection still in its handshake holds a slot; when the
  node is full it is the first to go once it has been stuck for a second
  (`HANDSHAKE_GRACE`), so silent sockets cannot lock honest peers out (tested); the eviction rule
  has no latency measure (Bitcoin also protects the lowest-ping peers); DNS seed
  answers are trusted for as long as the book is nearly empty, which is what a
  seed is; the stale-tip test uses a clock the test controls, not real 30 minutes.
- The active-chain hash list is still kept in memory: 32 B per nonblock, about
  1.7 MB per year of 10-minute nonblocks. Windowing it would put the reorg code at
  risk for a saving that small, so it was deliberately left as is.
- Known limits: no "test before evict" for `tried` (a colliding promotion demotes the old entry to
  `new`); address groups are IPv4 /16 and IPv6 /32 only (no Tor/I2P); a banned address
  as a whole, so many users behind one NAT share a fate; a storage failure stops the whole
  node (`fatal_error()`); the stale-tip and slow-peer detection of a mature node
  (replacing a peer that stops sending data mid-sync) is request expiry plus the
  idle timeout; the serve budget can slow an honest peer that syncs fat nonblocks
  faster than 8 MiB/s (a full window of 8 MB nonblocks can take longer than the
  request timeout: raise `request_timeout` or `serve_budget` for such a network).

## 8. RPC / API / wallet / miner

- **Planned, not implemented:** JSON-RPC on localhost only, cookie authentication, constant-time compare.
  Read-only REST for explorers and websites with rate limits.
- Wallet (`src/wallet.rs`): 24 BIP-39 words encode a 32-byte secret directly (not the BIP-39 seed
  stretching, so other BIP-39 wallets derive different keys from the same words); the key is
  `Keypair::from_seed(sha256("nothings/wallet/v1/key" || secret || index_le))`, frozen by a
  known-answer test. Address 0 serves receiving, mining and change; further indexes are extra receiving addresses, recorded in `addresses.<net>.txt`. The `nothings`
  binary runs the wallet inside the node process: this DEVIATES from the "wallet outside the
  node" rule. The phrase is read from its owner-only file (mode 0600 in a 0700 folder; on
  Windows a folder access list for the current account and SYSTEM, set with `icacls` at every
  start, `src/private.rs`) only to sign a payment, and the words, the derived seeds and the
  ML-DSA private key are wiped from memory afterwards (the SLH-DSA key wipes itself). Every
  signature is verified before it is used, against fault attacks. The node and the miner get
  only the public address. The phrase file is plaintext at rest (no passphrase yet). The node has no web page: it is driven from the
  terminal. Commands such as `nothings status` and `send` reach the running node over
  127.0.0.1 on a port of the system's choosing; the node writes that port and a fresh 256-bit
  key to `<net>/control.cookie` (owner-only) and deletes the file on exit. The key never
  crosses the socket: a command sends a fresh nonce and SHA-256(domain, key, nonce, command),
  the node refuses a nonce it has already seen, and it signs its answer the same way, so a
  program that takes the port of a stopped node cannot pass for it. The whole first line must
  arrive within 2 s, so idle connections cannot hold the 8 slots. `send` asks the node for a price first and passes the quoted fee back as a
  ceiling, so a fee that rose in between stops the payment. The node remembers its latest
  64 bans with the reason; it logs each one and `nothings peers` lists those in force. The
  test network relaxes the per-peer flood limits (`NodeConfig::for_test_network`): its
  difficulty starts near zero, and honest miners announcing hundreds of nonblocks a second
  were banned for it.
- Balances and coin selection read the address index (table `addr`: `lock || outpoint`), written
  in the same commit as the UTXO table and rebuilt on open if its marker does not match the tip.
- Contracts (desktop app, `contracts.<net>.txt`): name, policy text and, for a hash lock made
  here or seen revealed on the chain, its secret. The app derives the public key of address 0
  once (from the phrase) to put it in shared addresses, signs a contract payment with
  `Wallet::sign_pst_from` (only the coins of that one contract: a payment that also spends the
  wallet's own coins or another contract's is refused), and refuses to open a partially signed
  transaction whose stated amounts the chain contradicts. Swaps: the chain is searched for a revealed secret from where the contract could first
  have been used (`scan=` in the file), not just the recent nonblocks; once the secret is public
  the app claims a swap it receives in, and after the timeout it takes back a swap it paid into,
  both swept to address 0 in one output. It never reveals a secret it made itself, refuses to
  watch a swap contract that is not the plain two-way shape with its key in it, and refuses a
  swap whose refund times leave the side without the secret less than 36 nonblocks.
  `nothings wallet key` prints the same key.
- Address format: Base58Check, `Noth...`. HD keys from BIP-39 words derive an ML-DSA-87 seed and the three SLH-DSA seeds (see section 3a); SLIP-0010 Ed25519 keys do not spend.
- Miner (`src/miner.rs`): template from the mempool, coinbase worth subsidy plus fees with an
  extranonce in its memo, `dry_run` before spending work, midstate SHA-256d search (about 16 MH/s
  per core on an Apple M-series), built-in CPU and GPU miners. A `getnonblocktemplate`-style RPC for pools is planned, not implemented.

## 9. Decisions (owner, 2026-12-01)

1. Nonblock size 4 MB so nonblocks can carry messages (`memo`, up to 64 KiB each); raised to 8 MB
   with the move to ML-DSA-87 + SLH-DSA signatures (2026-12-08).
2. Own address format: Base58Check with network version bytes giving a fixed `Noth` prefix.
3. Genesis output is unspendable by rule (never enters the UTXO set).
4. Fees are policy, not consensus: the node estimates the fee rate itself from
   recent nonblocks and mempool fullness. Floor of 10 units per kB (a typical
   4 kB transfer costs 0.0000004 coin), so fees stay very cheap; messages
   pay the same per-kB rate, which is the only spam brake. No hard-coded
   multipliers.
5. No separate testnet: this goes straight to mainnet (hobby project). Regtest
   remains for tests (10-second spacing and a retarget every 10 nonblocks, so a
   local graphics card keeps finding nonblocks). Because mainnet is real, every consensus rule is still
   covered by tests and stage 7 hardening (fuzzing, audit) applies.
6. CI (`.github/workflows/ci.yml`) runs formatting, lints and every test on Linux and
   Windows for every change. macOS was dropped from CI because GitHub's macOS runners were
   too often unavailable.

## 10. Roadmap

Stages, their status and what is left: [ROADMAP.md](ROADMAP.md).
