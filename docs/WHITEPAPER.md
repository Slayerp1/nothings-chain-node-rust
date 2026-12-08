# Nothings: a proof-of-work chain with hybrid post-quantum signatures

**Whitepaper, draft of December 2026.** This describes what the reference implementation in
this repository does. The software is experimental and has not been independently audited:
do not put real value on it yet. Status, stages and build instructions are in
[ROADMAP.md](ROADMAP.md); engineering detail is in [DESIGN.md](DESIGN.md).

## Abstract

Nothings is a peer-to-peer ledger secured by proof of work. It keeps the parts of Bitcoin's
design that have held up (unspent outputs, SHA-256d proof of work, the chain with the most
work, a halving subsidy under a hard cap) and changes the parts where there is a known
weakness or a simpler choice. Every spend needs two signatures, one classical (Ed25519) and
one post-quantum (ML-DSA-44). There is no scripting language. Peer connections are encrypted
with a hybrid post-quantum key exchange. The node is written from scratch in Rust.

## 1. Money

- 1 coin = 100,000,000 units. All amounts are integers; consensus code uses no floating point.
- The subsidy of a nonblock (this chain's name for a block) starts at **53.60813009** coins and
  halves every **200,000** nonblocks, about 3.8 years at the target spacing.
- Total issuance is exactly **21,443,252** coins:
  `200000 × (2 × 5360813009 − popcount(5360813009)) = 2,144,325,200,000,000` units. A test
  asserts this, so a parameter change cannot silently inflate the supply.

| Era | Nonblock heights | Subsidy (coins) | Issued in the era (about) |
|---|---|---|---|
| 1 | 0 – 199,999 | 53.60813009 | 10.72 million |
| 2 | 200,000 – 399,999 | 26.80406504 | 5.36 million |
| 3 | 400,000 – 599,999 | 13.40203252 | 2.68 million |
| 4 | 600,000 – 799,999 | 6.70101626 | 1.34 million |

The genesis output can never be spent. There is no premine. Newly mined coins can be spent
after 100 further nonblocks.

## 2. Transactions

A transaction spends previous outputs and creates new ones. An output is an amount and a
32-byte **lock**. There is no script language. A lock commits either to one key, or to a
**spending policy** built from a few fixed parts, which removes the largest source of consensus
complexity while keeping what people use scripts for:

```
lock = SHA-256("nothings/lock/v2" || ed25519_public_key || mldsa44_public_key)   one key
lock = SHA-256("nothings/policy/lock/v1" || root of the policy tree)               a policy
```

A policy has up to 16 **branches**; any one of them can spend. A branch is

- *m* of *n* keys (up to 15), each a hybrid key as in section 3: **multisig**;
- optionally a **hash lock**: the 32-byte secret behind a SHA-256 hash must be shown;
- optionally an **absolute time lock**: not before a height, or before a time measured by the
  median time of the last 11 nonblocks;
- optionally a **relative time lock**: not before *k* nonblocks after the coin was created
  (up to 105,120, about two years).

The branches are the leaves of a hash tree; the lock commits to its root. A spend reveals only
the branch it uses and the path to the root, so unused keys and conditions stay private. From
these parts come shared wallets (2 of 3), savings that cannot be moved before a date,
hash-time-locked contracts for swaps between chains and, in principle, payment channels.

An address is the lock in Base58Check with network version bytes; mainnet addresses begin with
`Noth`.

- Encoding is binary and canonical: one object has exactly one encoding, and the decoder
  rejects non-minimal integers, trailing bytes and impossible counts.
- A signature covers the chain id, the input index, the amount and lock of **every** coin the
  transaction spends, and the branch the input uses. It cannot be replayed on another chain,
  moved to another input or branch, and a signer offline (a hardware device, a co-signer who
  only receives a file) cannot be lied to about the fee.
- A transaction's own `lock_time` is a height, or a Unix time checked against the median time
  past.
- Owners of a shared coin pass a **partially signed transaction** around as text
  (`nothings-pst1:...`) until enough have signed.
- A transaction may carry a **memo** of up to 64 KiB of raw bytes (text or a small image),
  covered by the signatures. See [MEMO.md](MEMO.md). Memos are public and permanent.

## 3. Signatures

Each input carries an Ed25519 signature (strict verification) **and** an ML-DSA-44 (FIPS 204)
signature over the same hash. Both must verify. Breaking one scheme, by a future quantum
computer or by a flaw in the newer lattice scheme, is not enough to spend. The lock commits to
both public keys, so neither can be swapped.

The price is size: a transaction with one input and two outputs is about 4 kB, so a full 4 MB
nonblock holds about 1,000 simple transactions (about 1.7 per second).

## 3a. Upgrades and history

Rule changes are voted on by miners with bits in the nonblock version, per retarget period, as
in Bitcoin's BIP 9: a change locks in when enough nonblocks of one period signal it, becomes
active one period later, and fails at its timeout. Software warns its user when most recent
nonblocks vote for a rule it does not know. Built-in **checkpoints** refuse any other chain at
their heights, and an optional **assumed-valid** nonblock lets a new node skip signature checks
(only those) for history leading to it. None are set before launch.

## 4. Nonblocks

The header is 84 bytes: version, previous hash, Merkle root, time (64-bit), compact target and
nonce. The body is at most 4 MB. The Merkle tree is domain separated and promotes an odd node
instead of duplicating it, which closes the mutation known from Bitcoin (CVE-2012-2459).

The first transaction, and only the first, creates new coins: at most the subsidy plus the
fees of the nonblock.

## 5. Proof of work and time

- The hash is SHA-256d of the header and must not exceed the target.
- The target spacing is **10 minutes**. Every **2016** nonblocks the target is recalculated with
  integer arithmetic over the 2015 gaps of the period (no off-by-one), limited to a factor of
  four per step.
- The chain starts at **difficulty about 35**, roughly one nonblock a minute for one graphics
  card doing 2.5 GH/s, so that the first period cannot be raced through. Difficulty may later
  fall as low as 1 if hashing power leaves.
- A nonblock's time must be later than the median of the previous 11 and no more than 2 hours
  in the future. The first nonblock of a period is tied to its parent's time, closing the
  time-warp attack.
- The valid chain with the **most accumulated work** wins. Nodes keep every branch that comes
  within 144 nonblocks' work of the tip, store undo data, and move between branches exactly.
  Weaker branches are downloaded only when their headers show enough work, so a cheap fork from
  long ago cannot fill the disk.
- A nonblock's version may not be below 1; higher versions are left open for future upgrades.

## 6. Network

Nodes speak a compact binary protocol: version handshake, headers-first synchronisation,
inventory relay of transactions and nonblocks, and address exchange. Every connection begins
with a Noise `XXhfs` handshake combining X25519 and ML-KEM-1024, so recorded traffic stays
unreadable unless both are broken.

The handshake does **not** authenticate the other end. An attacker on the path can relay
between two nodes unless the key of a peer has been pinned. Consensus validation does not
depend on the transport: a relaying attacker cannot create invalid coins, but can delay or
withhold data.

Connections follow Bitcoin Core: every node accepts peers unless told not to, keeps eight
ordinary outbound connections and two that carry nonblocks only (they reveal nothing about
where a transaction came from and keep a node on the real chain if its other peers are
hostile), and learns its own public address from the peers it dials, so a home node with a
changing address stays reachable without any setup beyond a forwarded port.

Defences against hostile peers include strict size limits checked before data is buffered,
misbehaviour scores and bans, per-peer rate and bandwidth budgets, connection limits, and an
address book designed to make isolation of a node (an eclipse attack) expensive.

## 7. Fees and the waiting room

Fees are policy, not consensus. The default floor is 10 units per kB. Each node estimates the
going rate from how full its pool of waiting transactions is. Replace-by-fee is on for every
transaction, so **an unconfirmed payment is never final**. Miners choose transactions by the
combined fee rate of a transaction and its unconfirmed parents.

## 8. Node storage

Full nonblocks and undo data live in append-only files; the tree index, the unspent-output
set, an **address index** and the best tip live in one database and change in a single atomic
commit. Memory use does not grow with the size of nonblocks, old files can be pruned, and the
database can be rebuilt from the files.

## 9. Wallet

A wallet is a 32-byte secret written as 24 words from the BIP-39 list. The words encode the
secret directly (without BIP-39 seed stretching), so other wallets will not derive the same
keys. Address `i` comes from `SHA-256("nothings/wallet/v1/key" || secret || i)`. Address 0
receives mining rewards and change; further addresses can be created at will, and one payment
can spend from several. The reference wallet stores the words in a local file **without a
password**.

The node is run and used from the terminal (`nothings help` lists the commands; a Linux server
is set up as in [SERVER.md](SERVER.md)). A server needs no browser: a running node is
asked for its status, balance and payments over the loopback interface, with a key only its
owner can read.

The desktop app also keeps **contracts**: shared addresses, time-locked savings and
hash-time-locked swaps. It shows their balances, prepares and signs their payments, combines
signatures from co-owners, and picks up a swap's secret by itself once the other side reveals it
on the chain. The fee of an ordinary payment follows the network: a payment on review is priced
again when the fee rate or the chain changes.

## 10. Mining

The reference software mines on CPUs and, through OpenCL, on graphics cards. Anyone can mine
with an address alone; the miner never holds a secret.

## 11. Security considerations

- **Majority hashing power.** Whoever controls most of the hashing power can rewrite recent
  history and double-spend. No amount of careful code prevents this. A young chain has little
  hashing power, and because the proof of work is SHA-256d, the same as Bitcoin's, hardware
  that could overwhelm it already exists and can be rented. Until the network's own hashing
  power is large, confirmations are weak evidence.
- **Unaudited code and libraries.** Neither this implementation nor the ML-DSA and ML-KEM
  library it uses has had an independent audit.
- **Local secrets.** Anyone who can read the wallet file can spend the coins.
- **Unauthenticated transport**, as described in section 6.
- **Permanence.** Whatever is put in a memo is public for as long as the chain exists.
- **Quantum computers.** Every key, in plain addresses and in every branch of a policy, is
  hybrid: breaking elliptic curves alone opens nothing. A policy's unused branches stay hidden
  behind hashes until spent. The hashes (SHA-256) keep about 128 bits of security against
  Grover's algorithm.
- **Time locks** are only as good as the clock they use: heights are exact, times follow the
  median of 11 nonblocks, which miners can shift by an hour or two.

## 12. Summary of deliberate differences from Bitcoin

| Bitcoin | Nothings |
|---|---|
| secp256k1 ECDSA / Schnorr | Ed25519 and ML-DSA-44, both required |
| Script | fixed parts: keys, *m* of *n*, hash lock, time locks, in a hidden branch tree |
| 21 million, halving every 210,000 | 21,443,252, halving every 200,000 |
| starts at difficulty 1 | starts at difficulty about 35 |
| duplicate-last Merkle node | promoted odd node, domain separated |
| retarget off-by-one, time-warp | both fixed |
| no chain id in signatures | chain id, input index and every spent amount signed |
| optional encrypted transport | always encrypted, hybrid post-quantum |
