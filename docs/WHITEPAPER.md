# Nothings: a proof-of-work cryptocurrency with quantum-safe signatures

**Whitepaper, December 2026.** This describes what the software in this repository actually
does. The software has not been audited by an outside party and the main network has not
launched: do not put real value on it yet. What is finished and what is left is in
[ROADMAP.md](ROADMAP.md); the engineering detail behind every statement is in
[DESIGN.md](DESIGN.md).

## Summary

Nothings is digital money that no company or server controls. Computers around the world
(**nodes**) each keep a full copy of every payment ever made and check every new one against
the same rules. New payments are grouped into **nonblocks** (this chain's word for what Bitcoin
calls a block), and **miners** compete to add the next nonblock by doing a large amount of
computation, called **proof of work**. Rewriting history would mean redoing all that work.

The design follows Bitcoin where Bitcoin has proved itself, and changes it in a few places:

1. **Every payment is signed twice**, with two quantum-safe methods built on unrelated
   mathematics (ML-DSA-87 on lattices, SLH-DSA on hash functions). The network accepts a
   payment only if both signatures are correct, so breaking one method is not enough to steal
   coins.
2. **There is no scripting language.** Shared wallets, time locks and swaps are built from a
   few fixed parts.
3. **All traffic between nodes is encrypted**, with a classical and a quantum-safe key
   exchange combined.
4. A handful of known weaknesses in Bitcoin's rules are fixed (section 13).

## Words used in this paper

| Word | Meaning |
|---|---|
| **coin** | The unit people talk about. 1 coin = 100,000,000 **units**, the smallest amount. |
| **nonblock** | A bundle of payments added to the chain, about every 10 minutes. Same role as a Bitcoin block. |
| **chain** | All nonblocks in order, each pointing to the one before it. |
| **node** | A program that keeps the chain and checks every rule. |
| **miner** | A node that also searches for the next nonblock and is paid for it. |
| **output** | A sum of coins sitting at an address, waiting to be spent. A payment spends outputs and creates new ones. |
| **lock** | The 32-byte fingerprint that says who may spend an output. An address is a lock written in letters. |
| **signature** | Proof, made with a secret key, that the owner of a coin approves a payment. |

## 1. Money

- All amounts are whole numbers of units. No rule of the chain uses fractions or floating
  point, so every node computes exactly the same result.
- A miner who finds a nonblock receives new coins, the **subsidy**, plus the fees of the
  payments in it. The subsidy starts at **53.60813009** coins and halves every **200,000**
  nonblocks, about every 3.8 years.
- In total exactly **21,443,252** coins will ever exist:
  `200000 × (2 × 5360813009 − popcount(5360813009)) = 2,144,325,200,000,000` units.
  A test checks this number, so a change to the parameters cannot quietly create more coins.

| Period | Nonblocks | Subsidy (coins) | Coins created in the period (about) |
|---|---|---|---|
| 1 | 0 – 199,999 | 53.60813009 | 10.72 million |
| 2 | 200,000 – 399,999 | 26.80406504 | 5.36 million |
| 3 | 400,000 – 599,999 | 13.40203252 | 2.68 million |
| 4 | 600,000 – 799,999 | 6.70101626 | 1.34 million |

There is no premine: nobody received coins before mining started. The coins of the very first
nonblock (the **genesis**) can never be spent. Newly mined coins can be spent once 100 more
nonblocks have been added, so that a short-lived fork cannot leave spent coins behind.

## 2. Payments

A payment (a **transaction**) takes existing outputs and creates new ones. Each output is an
amount and a lock. The lock is a fingerprint (SHA-256 hash) of what is needed to spend it:

```
lock = SHA-256("nothings/lock/v3" || ml_dsa_87_public_key || slh_dsa_public_key)   one owner
lock = SHA-256("nothings/policy/lock/v1" || root of the policy tree)              rules, see section 4
```

An address is the lock written in Base58Check. Main network addresses start with `Noth`,
public test network addresses with `Ntst`, private test network (regtest) addresses with `Nreg`.

What a signature covers:

- the identity of the chain, so a payment cannot be copied onto another chain;
- which input it signs, so it cannot be moved to another input;
- the amount and lock of **every** coin the payment spends, so a signer who only sees a file
  (a hardware wallet, a co-owner) cannot be deceived about the fee;
- for shared coins, which rule (branch) is used.

Other properties:

- Every object has exactly one valid byte encoding; anything else is refused. This removes a
  class of bugs where two nodes read the same data differently.
- A payment can be made valid only after a given nonblock height or time (`lock_time`).
- A payment may carry a **memo** of up to 64 KiB: text or a small picture, covered by the
  signatures. Memos are public and permanent. See [MEMO.md](MEMO.md).

## 3. Two signatures on every payment

Every input of every payment carries **two signatures over the same data**:

| | ML-DSA-87 | SLH-DSA-SHA2-256s |
|---|---|---|
| Kind | lattice-based, NIST standard FIPS 204 (2024) | hash-based, NIST standard FIPS 205 (2024) |
| Rests on | hard problems on module lattices | only the hash function SHA-2 |
| Against a quantum computer | safe | safe |
| Public key / signature | 2,592 / 4,627 bytes | 64 / 29,792 bytes |

A node checks the ML-DSA-87 signature first (it is the faster check) and the SLH-DSA signature
second. **If either one is wrong, the payment is refused.** This rule is part of consensus: every node enforces it on
every input, there is no way to send a payment with only one signature, and a nonblock that
contains one is invalid.

Why two: the quantum-safe methods are young, and a new kind of attack on one family of
mathematics is always possible. The two methods share nothing: an attack on lattices says
nothing about hash functions, and the other way round. If a weakness is found in ML-DSA,
SLH-DSA still protects every coin, and if one is found in SLH-DSA, ML-DSA still does. An
attacker has to break both at the same time.

Classical signatures such as Ed25519 or Bitcoin's secp256k1 are not used at all: a large
quantum computer breaks every elliptic curve, whatever its size, with Shor's algorithm.

The lock is a fingerprint of **both** public keys, so an attacker cannot keep one half and swap
in their own key for the other.

**How strong.** Both methods are used at NIST's highest security category, 5: breaking either
is meant to be at least as hard as finding an AES-256 key, about 2²⁵⁶ operations for a classical
computer and still far out of reach for a quantum one. For comparison, Bitcoin's signatures
give about 128 bits against a classical computer and none against a large quantum computer.
"256 bits" is the strength, not the key length.

**The price is size and speed.** A simple payment (one input, two outputs) is about 37 KB
instead of about 250 bytes in Bitcoin, so a full 8 MB nonblock holds about 215 simple payments,
about one every three seconds. Making an SLH-DSA signature takes a computer a few tenths of a
second (wallets sign several inputs in parallel); checking one takes about a millisecond.

## 4. Shared wallets, time locks and swaps (policies)

Instead of a scripting language, a lock can stand for a **policy**: up to 16 alternative rules
(**branches**). A coin can be spent by meeting any one branch. Each branch is:

- *m* of *n* keys must sign (up to 15 keys, each a double key as in section 3), for example
  2 of 3 for a shared wallet;
- optionally a **hash lock**: whoever spends must reveal a 32-byte secret whose fingerprint is
  known in advance;
- optionally an **absolute time lock**: not before a nonblock height or a date (the date is
  measured by the median time of the last 11 nonblocks, which miners cannot shift far);
- optionally a **relative time lock**: not before *k* nonblocks after the coin was created
  (at most 105,120, about two years).

The branches form a hash tree, and the lock is a fingerprint of its root. A payment reveals
only the branch it uses, so the other keys and conditions stay private.

From these parts come shared wallets, savings that cannot be moved before a date, swaps with
other blockchains (hash-time-locked contracts) and, in principle, payment channels. A swap
with another blockchain needs a contract there locked the same way: SHA-256 of a 32-byte
secret.

Owners of a shared coin pass a **partially signed payment** to each other as text
(`nothings-pst1:...`) until enough of them have signed.

## 5. Rule changes and history

Miners vote on new rules with bits in each nonblock, per period of 2,016 nonblocks, as in
Bitcoin's BIP 9: a change is locked in when enough nonblocks of one period vote for it, takes
effect one period later, and is dropped if it does not get there in time. The software warns
its user when most recent nonblocks vote for a rule it does not know, which means it should be
updated.

The software can also carry **checkpoints** (fixed nonblocks no other chain may replace) and an
**assumed-valid** nonblock (history leading to it skips signature checks, and only those, to
start faster). None are set before launch.

## 6. Nonblocks

A nonblock has an 84-byte header (version, the fingerprint of the previous nonblock, the
fingerprint of its payments, time, difficulty target and a number the miner varies) and at
most 8 MB of payments (large signatures need the room).

The payments are summarised in a Merkle tree. Bitcoin's tree has a known flaw (CVE-2012-2459)
that lets two different lists of payments give the same fingerprint; this tree is built
differently and does not have it.

The first payment of a nonblock, and only that one, creates new coins: at most the subsidy plus
the fees of the nonblock.

## 7. Mining, difficulty and time

- To add a nonblock, a miner must find a header whose double SHA-256 hash is below the
  **target**. This takes many attempts; the lower the target, the harder the work.
- Nonblocks should come every **10 minutes** on average. Every **2,016** nonblocks the target
  is recalculated from how fast they actually came, by at most a factor of four at a time.
  Bitcoin's version of this calculation has two known flaws (an off-by-one and the "time warp"
  attack); both are fixed here.
- The chain starts at **difficulty about 35**, about one nonblock a minute for one graphics
  card doing 2.5 GH/s, so the first period cannot be rushed. Difficulty can later fall to 1 if
  miners leave.
- A nonblock's time must be later than the median of the previous 11 and at most 2 hours in the
  future.
- If two versions of the chain compete, nodes follow the one with the **most accumulated
  work**. Nodes keep competing branches and can switch exactly, undoing and redoing payments.
  A node downloads a competing branch only once its headers prove enough work, so a cheap fork
  from long ago cannot fill its disk.
- Mining needs only an address: the miner never holds a secret key. The software mines on
  processors and, through OpenCL, on graphics cards.

## 8. Network

**Encryption.** Every connection starts with a key exchange that combines X25519 (classical)
and ML-KEM-1024 (quantum-safe, NIST FIPS 203, its strongest level). The session keys depend on
both, so recorded traffic stays unreadable unless both are broken. The data itself is encrypted
with ChaCha20-Poly1305 and 256-bit keys.

This encryption hides traffic but does **not** prove who is on the other end. Someone sitting
on the network path could relay between two nodes, unless a node has **pinned** the key of the
peer. Even then the attacker could only delay or withhold data: every node checks every rule
itself, so no one can make it accept invalid coins.

**Connections, as in Bitcoin Core.**

- Every node accepts connections from others (port 9000) unless told not to. A network where
  only a few servers accept connections is easy to cut off.
- Each node opens 8 ordinary connections and 2 more that carry only nonblocks. Those two
  reveal nothing about where a payment came from, which makes them hard to find and attack, and
  they keep the node on the real chain even if all its other peers lie.
- A node learns its own public address from the nodes it connects to and announces it. A home
  node whose address changes stays reachable; its owner only needs to forward the port on the
  router.

**Three networks.** The main network (port 9000), a public test network for anyone to join
(`--testnet`, port 19100, worthless coins, difficulty low enough for a processor) and a
private one for experiments on a single computer (`--regtest`, port 19000). They have
different geneses, message prefixes and address prefixes (`Noth`, `Ntst`, `Nreg`), so they
cannot mix. A new node finds its first peers from addresses built into the program
(`contrib/seeds`), which volunteers add by pull request; after that it learns addresses from
its peers. A seed is only a first contact: the node still checks every rule itself.

**Defences** against hostile peers: size limits checked before any data is stored, penalty
scores and 24-hour bans, per-peer limits on messages and bandwidth, connection limits, and an
address book built to make it expensive to surround a node with an attacker's peers (an
eclipse attack).

## 9. Fees and waiting payments

Fees are not fixed by the rules; each node sets its own policy. The default minimum is 10 units
per kB, about 0.0000004 coin for a simple payment. Each node estimates the going rate from how
many payments are waiting. Miners pick payments by fee per byte, counting a payment together
with its unconfirmed parents.

A waiting payment can be replaced by another that pays a higher fee (**replace-by-fee**), for
every payment. So **a payment is not final until it is in a nonblock**, and is safer the more
nonblocks follow it.

## 10. Storage

Nonblocks are kept in append-only files on disk; the index, the list of unspent outputs, an
index by address and the current tip are kept in a database and updated in one step, so a
crash or power loss never leaves a half-written state. Memory use does not grow with the size
of nonblocks, old files can be deleted (**pruning**; built into the storage, not yet an option in the
programs), and the database can be rebuilt from the files.

## 11. Wallet and apps

A wallet is a 32-byte secret written as **24 words** from the BIP-39 word list. The words
encode the secret directly, so other BIP-39 wallets will **not** find the same coins from them.
Address number `i` comes from `SHA-256("nothings/wallet/v1/key" || secret || i)`. Address 0
receives mining rewards and change; more addresses can be created, and one payment can spend
from several.

The software stores the 24 words in a local file **without a password**: anyone who can read
that file can spend the coins. Write the words on paper and keep them safe.

- **`nothings`** runs in a terminal or as a server service ([SERVER.md](SERVER.md)). Commands
  such as `nothings status` or `nothings send` talk to the running node on the same computer,
  using a key only its owner can read. It has no web page.
- **Nothings Core** is the desktop app. Besides the wallet and miner it manages **contracts**:
  shared addresses, time-locked savings and swaps. It shows their balances, prepares and signs
  their payments, combines signatures from co-owners, and finishes a swap by itself while it
  runs: it claims with the secret once the other side reveals it on the chain, and takes back
  coins it paid in once the refund time comes. It never reveals a secret it made itself (the
  owner first checks that the partner paid), and it refuses a swap whose refund times would
  let the partner take both sides.

## 12. Risks

- **A majority of mining power.** Whoever controls most of the mining power can rewrite recent
  history and spend the same coins twice. No code can prevent this. A young chain has little
  mining power, and because Nothings uses the same proof of work as Bitcoin (SHA-256d),
  machines strong enough to overwhelm it already exist and can be rented. Until the network has
  a lot of its own mining power, confirmations are weak evidence.
- **Unaudited code.** Neither this software nor the ML-DSA, SLH-DSA and ML-KEM libraries it
  uses has had an independent audit.
- **The wallet file.** Anyone who can read it can spend the coins.
- **Who is on the other end** of a connection is not proven (section 8).
- **Memos are permanent.** What is put in a memo stays public for as long as the chain exists.
- **Quantum computers.** Every key, in plain addresses and in every branch of a policy, is a
  double quantum-safe key: breaking one signature method alone opens nothing. Unused branches of a policy stay
  hidden behind hashes. SHA-256 keeps about 128 bits of security against quantum search
  (Grover's algorithm).
- **Time locks** are as good as their clock: heights are exact; dates follow the median of 11
  nonblocks, which miners can shift by an hour or two.

## 13. Deliberate differences from Bitcoin

| | Bitcoin | Nothings |
|---|---|---|
| Signatures | one: secp256k1 ECDSA or Schnorr, broken by a large quantum computer | two quantum-safe ones on every input, ML-DSA-87 **and** SLH-DSA-SHA2-256s; both are checked and both must be valid |
| Spending rules | Script, a small programming language | fixed parts: keys, *m* of *n*, hash lock, time locks, in a tree of hidden branches |
| Supply | 21 million, halving every 210,000 blocks | 21,443,252, halving every 200,000 nonblocks |
| First difficulty | 1 | about 35 |
| Merkle tree | duplicates the last item (CVE-2012-2459) | odd item moved up, domain separated |
| Difficulty adjustment | off-by-one, open to time warp | both fixed |
| What a signature covers | no chain identity; every spent amount only in Taproot | the chain, the input, every spent amount and lock, always |
| Connections between nodes | encryption optional (BIP 324), classical only | always encrypted, classical and quantum-safe together |
