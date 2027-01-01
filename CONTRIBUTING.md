# Contributing to FerroSeal

Thank you for considering contributing to FerroSeal. Security-critical Rust projects depend on clear, conservative, well-tested changes.

## Local Development Setup

- Install Rust **1.83+** (`rustup update stable`).
- Clone the repository and run the workspace checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test --doc --workspace
```

## Coding Standards

1. **No unnecessary `unsafe`:** Pure cryptographic and CLI crates enforce `#![forbid(unsafe_code)]`. Any `unsafe` block in OS/FFI crates must include a `// SAFETY:` comment explaining the exact invariants upheld.
2. **No panics on untrusted input:** Do not use `.unwrap()` or `.expect()` when parsing headers, trailers, network responses, or user inputs. Return structured `CoreError` / `Result` values.
3. **Constant-time comparisons:** Compare MACs, tags, and secrets using `subtle::ConstantTimeEq`.
4. **Zeroize secrets:** Wrap sensitive buffers and key material in `SecretKey` or `Zeroizing<T>`.
5. **Commit messages:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `perf:`).

## Running Benchmarks & Fuzzing

```bash
# Criterion benchmarks
cargo bench -p ferroseal-core

# Fuzzing (requires nightly + cargo-fuzz)
cd crates/ferroseal-core/fuzz
cargo +nightly fuzz run fuzz_container_parser
```

## Security Issues

Never open a public PR or issue for an unpatched vulnerability. Follow [SECURITY.md](SECURITY.md).

