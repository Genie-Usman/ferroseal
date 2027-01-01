## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Security / cryptographic hardening
- [ ] Documentation / specification update
- [ ] Performance or CI improvement

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets` passes without new warnings
- [ ] `cargo test --workspace` passes
- [ ] `cargo check -p ferroseal-wasm --target wasm32-unknown-unknown` passes (if touching core/KMS/crypto-agility/wasm)
- [ ] No new `unsafe` blocks without a `// SAFETY:` comment
- [ ] Updated `docs/SPEC.md` / `README.md` if wire format or CLI flags changed
