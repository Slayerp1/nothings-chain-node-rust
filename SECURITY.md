# Security

Nothings handles money. A bug in consensus, the network code or the wallet can lose coins or
split the network, so please report it privately first.

## Reporting a vulnerability

Use GitHub's private reporting: the **Security** tab of this repository, then
**Report a vulnerability**. Please do not open a public issue, pull request or discussion for
a vulnerability.

Include what you found, how to reproduce it (a failing test is ideal) and what an attacker
could do with it. You will get an answer within a few days; a fix is published together with
an advisory once nodes can update, and you are credited unless you prefer not to be.

## What counts

- Anything that makes a node accept an invalid nonblock or transaction, reject a valid one,
  or disagree with other nodes about the chain.
- Creating or destroying coins, spending without both signatures, bypassing a time lock or a
  hash lock.
- Crashing, stalling or exhausting the memory or disk of a node from the network.
- Isolating a node from honest peers (eclipse attacks) more cheaply than the design intends.
- Reading the wallet phrase or the control channel key from another account or over the network.

Known limits that are not bugs are listed in [docs/WHITEPAPER.md](docs/WHITEPAPER.md)
(section 11) and [docs/DESIGN.md](docs/DESIGN.md), such as majority hashing power and the
unauthenticated transport.

## Supported versions

Only the latest release. The software is pre-launch and unaudited.
