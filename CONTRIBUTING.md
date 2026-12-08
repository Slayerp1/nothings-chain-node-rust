# Contributing

Thank you for helping. The rules are few and strict, because this code decides who owns coins.

## Before you start

- Open an issue to discuss anything larger than a small fix, and every change to consensus
  rules or the network protocol.
- Security problems go through [SECURITY.md](SECURITY.md), not an issue.

## Rules for changes

- **No consensus rule without a test that fails without it.**
- No `unsafe` outside `crates/gpu`; the library and the programs forbid it.
- No floating point in consensus code; amounts are integers.
- Anything read from the network or the disk is untrusted: check sizes before allocating.
- Keep dependencies few; say why a new one is needed.

## Checks

Every pull request must pass these checks (CI runs them on Linux and Windows):

```
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
cargo test --release --workspace
cargo build --release --no-default-features --bin nothings
```

Longer runs for changes to decoders or validation:

```
FUZZ_ITERS=1500000 cargo test --release --test fuzz
```

## Style

Write comments that say why, in plain English. Name things by what they are on this chain
(a block is a *nonblock*). Documents are read by people who are not developers: explain a
term before using it. Keep commits focused, with a message that says what changes and why.

By contributing you agree that your work is published under the [MIT License](LICENSE).
