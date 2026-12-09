# Contributing to Diskrete

Thanks for helping improve Diskrete.

## Ground Rules

- Write direct, accurate prose in docs, UI copy, and code comments.
- Keep descriptions truthful to what actually ships:
  - `i2p_sam` is a fail-closed placeholder in `0.3.x`, not an active transport.
  - MSE/PE is stream obfuscation only, never cryptographic encryption or confidentiality.
  - Windows (DPAPI), macOS (Keychain), and Linux (Secret Service over D-Bus) wrap the vault key natively, while headless Linux and macOS setups without a desktop keyring daemon use a passphrase file (`--vault-passphrase-file` / `DISKRETE_VAULT_PASSPHRASE_FILE`) or systemd `LoadCredential`.
- Preserve core security invariants: keep `#![forbid(unsafe_code)]` across all 13 non-`bt-sys` workspace crates and `src-tauri`, keep `#![deny(clippy::undocumented_unsafe_blocks)]` in `crates/bt-sys` and `tools/diskrete-wfp-helper`, keep `clippy.toml` socket bans intact, and route all network I/O through `bt_net::NetTransport`.

---

## Comments

1. Use language-native doc comments first:
   - Rust: open crates and modules with `//!` explaining responsibilities and security boundaries. Document public types, traits, config options, and non-obvious functions with `///`, adding `# Errors`, `# Panics`, or `# Safety` sections when relevant.
   - TypeScript: add concise `/** ... */` JSDoc comments on exported hooks, store actions, and non-obvious helpers.
2. Reserve inline callout prefixes for three cases:
   - `// SAFETY:` mandatory on every `unsafe` block and unsafe FFI precondition (enforced by `#![deny(clippy::undocumented_unsafe_blocks)]`).
   - `// SECURITY:` sparingly, on non-obvious boundaries where removing or reordering a check would silently introduce a leak, bypass, or path escape.
   - `// INVARIANT:` sparingly, on state-machine, lock-ordering, or memory-layout invariants callers must preserve.
3. Use plain `//` comments to explain why a non-obvious decision exists (OS quirks, protocol edge cases, backpressure thresholds). Cite public standards and OS primitives (`BEP 27`, `BEP 52`, `BEP 29`, `RFC 9110`, `DPAPI`, `IP_IFLIST`, `O_NOFOLLOW`), avoid internal tracking labels, and track follow-up work in GitHub issues instead of leaving unfinished-work markers in code.
4. Put cross-crate design and API contracts in `//!` module docs and [`CONTRACTS.md`](CONTRACTS.md), and keep change rationale in commit and PR descriptions.

---

## Commits & Pull Requests

- Subject lines should be imperative, plain English, and 72 characters or fewer without internal tracking tags (for example: `fix(bt-disk): await cache flush before applying download markers`).
- Include a short body explaining why a non-obvious change was needed.
- Fill out [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) concisely.
- AI-assisted contributions are welcome as long as the code, comments, docs, and commit/PR notes are verified and follow these standards.

---

## Checks Before Opening a PR

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo deny check
cargo doc --workspace --no-deps
cargo test --workspace --no-fail-fast
pnpm --dir ui check
```

See [`README.md`](README.md) for Windows symlink test notes and [`SECURITY.md`](SECURITY.md) for security reporting details.
