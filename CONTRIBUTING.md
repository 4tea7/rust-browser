# Contributing

## Quick start

```bash
# Rust core: build, test, lint (no Android SDK needed)
cargo build --release
cargo test                      # unit + integration + doc tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
python3 tools/check-jni.py      # JNI surface must match FerrisNative.kt

# Throughput of the blocking pipeline (offline, no fixtures needed)
cargo run --release --example blocker_bench

# Android app (needs Android SDK 35 + NDK 27)
./scripts/build-rust.sh && ./scripts/build-apk.sh
```

The toolchain is pinned by `rust-toolchain.toml`; `rustup` installs `clippy` and
`rustfmt` automatically.

## Ground rules

* **Policy lives in Rust, pixels in Kotlin.** If a decision can be made without
  the Android framework, it belongs in `rust/src` with a unit test.
* **No `unwrap`/`expect`/`panic!` in library code.** The lints in `Cargo.toml`
  enforce it; tests may use them freely (`rust/clippy.toml`).
* **Adversarial input is a test case.** New parsing code needs a case in
  `rust/tests/pipeline.rs::adversarial_inputs_never_panic` (or an equivalent) —
  a panic across JNI is a crash for the user.
* **Every JNI export is panic-guarded** with `crash_guard` and has the
  `(JNIEnv, JClass, …)` signature JNI expects.
* **Fail closed on unsupported rules.** Widening a declarative rule silently
  causes over-blocking users cannot diagnose; mark it unsupported and count it.
* **Cite the audit.** Fixes for items in `docs/AUDIT.md` should keep the doc
  current.

## Commit / PR checklist

- [ ] `cargo test` green, `cargo clippy --all-targets -- -D warnings` clean
- [ ] `cargo fmt --check` clean, `python3 tools/check-jni.py` passes
- [ ] New behaviour has a test; new user-visible behaviour is in `CHANGELOG.md`
- [ ] `docs/ARCHITECTURE.md` / `docs/SECURITY.md` updated when the design or data
      flow changes
