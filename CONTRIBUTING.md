# Contributing to FerroSeal

Thank you for considering contributing to FerroSeal. Security-critical Rust projects depend on clear, conservative, well-tested changes.

## Local Development Setup

- Install Rust **1.88+** for core/CLI crates, or latest stable for the Tauri v2 Desktop app (`rustup update stable`).
- Clone the repository and run the workspace checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test --doc --workspace
```

## Coding Standards

1. **No unnecessary `unsafe`:** Cryptographic modules (`ferroseal-core::{crypto,format,stream,compress,package}`, `ferroseal-crypto-agility`) and CLI/WASM crates enforce `#[forbid(unsafe_code)]`. Any `unsafe` block in OS/FFI crates (`memory/locked.rs`, `policy.rs`, `ferroseal-ffi`, `ferroseal-sfx*`) must include a `// SAFETY:` comment explaining the exact invariants upheld.
2. **No panics on untrusted input:** Do not use `.unwrap()` or `.expect()` when parsing headers, trailers, network responses, or user inputs. Return structured `CoreError` / `Result` values.
3. **Constant-time comparisons:** Compare MACs, tags, and secrets using `subtle::ConstantTimeEq`.
4. **Zeroize secrets:** Wrap sensitive buffers and key material in `SecretKey` or `Zeroizing<T>`.
5. **Commit messages:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `perf:`).

## Running Benchmarks & Fuzzing

```bash
# Criterion benchmarks
cargo bench -p ferroseal-core

# Fuzzing (requires nightly + cargo-fuzz; run from crates/ferroseal-core/)
cd crates/ferroseal-core
cargo +nightly fuzz run fuzz_container_parser
cargo +nightly fuzz run fuzz_chunk_mutation
```

## Security Issues

Never open a public PR or issue for an unpatched vulnerability. Follow [SECURITY.md](SECURITY.md).

