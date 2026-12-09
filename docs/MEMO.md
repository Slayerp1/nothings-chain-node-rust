# Messages and small pictures in a payment (memo)

Every payment can carry a **memo**: a short text or a small picture stored on the
chain together with the payment. It is signed like the rest of the payment, so
nobody can change it afterwards, and **everyone can read it, forever**.

- The rules of the chain allow up to **64 KiB** per memo.
- Nodes pass on memos up to **32 KiB** by default. This is each node's own policy
  and can change without changing the rules.

## Store raw bytes, not base64

A memo is plain bytes. Put a picture in as its file bytes (WebP, PNG, JPEG,
GIF). Base64 makes data a third larger, and fees are paid per byte, so it only
costs more. A wallet or website may convert to base64 to display the picture
(for example in a `data:` URL), never to store it on the chain.

## In Nothings Core

Nothings Core attaches a picture or a file in the send form. A picture is shrunk and
recompressed until it fits the 32 KiB relay limit; other files are deflated when that helps,
and are refused if they still do not fit. A received file is shown or saved, never opened by
the app. The terminal program sends text only (`--memo`, up to 80 bytes).

## Rough sizes (typical)

| Image | WebP | PNG | JPEG |
|---|---|---|---|
| 64x64 avatar | 2-4 KB | 4-10 KB | 3-6 KB |
| 128x128 | 5-12 KB | 15-30 KB | 8-15 KB |
| 256x256 | 15-40 KB | 50-120 KB (too big) | 20-45 KB |

Anything over 32 KiB is not passed on by default nodes; over 64 KiB it is not
valid at all. Prefer WebP and strip metadata (EXIF) before sending: it makes the
image smaller and does not publish location data forever.

## Cost, and what really limits spam

Fees are paid per byte of the whole payment: about 37 KB for the payment itself
(mostly the two post-quantum signatures) plus the memo. At the minimum of 10 units per kB, a
payment with a 20 KB picture costs about 570 units, 0.0000057 coin.

Be clear about how weak that brake is. Filling a whole 8 MB nonblock at the
floor costs 80 000 units (0.0008 coin) against a subsidy of 53.6 coin per
nonblock, and the fee goes to the miner, so it is income rather than a cost to
the network. If every nonblock were full, the chain would grow by about 1.15 GB
per day, roughly 420 GB per year. Nothing in consensus prevents that.

What actually limits it:

- **Hard caps (consensus):** 8 MB per nonblock, 64 KiB per memo, 1 000 000 bytes
  per transaction.
- **Backlog-driven fee estimate (policy):** while more is waiting than the next
  nonblocks can carry, the going rate rises above the floor, so sustained
  flooding becomes expensive in proportion to the backlog it creates.
- **Relay policy, changeable without a fork:** the memo relay limit (32 KiB by
  default), the fee floor and the dust limit can be tightened if growth ever
  becomes a problem.
- **Pruning** lets nodes that do not need old nonblocks drop them.

## Convention (not enforced by consensus)

The chain does not look inside a memo. Wallets should agree on a one-byte kind
at the start so any wallet can show it:

| First byte | Meaning | Rest of the memo |
|---|---|---|
| `0x00` | UTF-8 text | the text |
| `0x01` | image/webp | image bytes |
| `0x02` | image/png | image bytes |
| `0x03` | image/jpeg | image bytes |
| `0x04` | image/gif | image bytes |
| `0xFF` | other | ASCII MIME type, a `0x00` byte, then the data |

An empty memo means no memo. Unknown first bytes must be treated as opaque data,
never executed or rendered as markup. Clients must decode images in a sandboxed,
size-limited decoder: a memo is untrusted input from anyone.

## Privacy and permanence

A memo is public and permanent: every node stores it forever (unless it prunes),
and it cannot be edited or deleted afterwards. Do not put anything in a memo that
you would not publish permanently under your address.
