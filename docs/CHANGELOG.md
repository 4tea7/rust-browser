# Changelog

All notable changes to RRF Browser. Versions before 2.7.1 were not tracked in
this file; see the git history.

## [2.7.1] — hardening pass ("top tier" audit)

Full findings: [`docs/AUDIT.md`](AUDIT.md).

### Fixed — crash / data loss

* `nativeCosmeticCss` always returned a null pointer (the export ignored its
  `JNIEnv` and referred to a helper that did not exist), so the cosmetic
  stylesheet fallback silently injected the text `null` on every page load.
  It now returns `blocker::COSMETIC_CSS`.
* Every JNI export is panic-guarded; `panic = "abort"` removed from the release
  profile, so a Rust bug can no longer kill the process with no trace.
* Settings no longer reset wholesale when the schema changes (`#[serde(default)]`
  + validation/repair on load).
* Bare LAN/loopback addresses (`192.168.1.1`, `router.local`) are no longer
  force-upgraded to `https://`, which made router admin pages fail to load.
* Bookmark HTML export escapes attribute values and text (`"`, `<`, `>`, `&`).

### Fixed — ad blocking

* Three "blocked hosts" were dead entries containing paths/spaces and could
  never match (`pinterest.com/pin/create`, `linkedin.com/trk`,
  `clearcode detect`); they moved to the path-fragment table.
* uBO/AdGuard scriptlet lines (`##+js(...)`, `#%#…`, `#$#…`) no longer leak into
  the cosmetic stylesheet as invalid CSS selectors.
* `redirect` rules without a plain URL (`extensionPath`, `regexSubstitution`,
  `transform`) are reported as unsupported instead of silently blocking the
  resource they were meant to rewrite.
* Rules using unimplemented *narrowing* conditions (`requestMethods`,
  `excludedResourceTypes`, `tabIds`, `topDomains`, `responseHeaders`, …) are
  unsupported instead of being widened; failures are visible in `dnr::stats()`.
* Equal-priority precedence now follows Chrome exactly
  (`allow > allowAllRequests > block > upgradeScheme > redirect`, then rule id).
* `||domain` anchors only match inside the host, never in a URL's path.
* `extract_host` handles protocol-relative URLs and trailing dots; a new
  suffix-list-aware `extract_domain` fixes `example.co.uk` → `co.uk`.
* Chrome Web Store update-check URLs advertise the device's real ABI
  (`nativeCrxUrlForArch`), not a hardcoded `arm64`.

### Fixed — privacy

* Favicons are fetched from the site itself; the Google favicon service (which
  leaked every visited host to Google) is gone.

### Performance

* `dnr` compiles an index (host anchors + literal three-grams) instead of
  scanning every rule per request; the miss path went from ~1900 µs to
  microseconds on an EasyList-sized rule set (`cargo run --release --example
  blocker_bench`).
* Token matching is iterative, so wildcard patterns can no longer backtrack
  exponentially.
* The URL is lowercased once per request rather than once per rule; domain
  suffix comparisons and the built-in blocker no longer allocate per comparison.
* `RwLock` instead of `Mutex` for the compiled rule store, with poison recovery
  instead of failing open.
* Extension manifests are parsed once per payload instead of per navigation.
* Rule sets are capped (`dnr::MAX_RULES`) and truncation is reported.

### Tooling, tests, docs

* CI now runs `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  a JNI surface check and the integration tests.
* `rust-toolchain.toml` pins the toolchain; `[workspace.lints]` encodes the lint
  policy (including `unwrap_used`/`expect_used`/`panic` denial in library code).
* New `rust/tests/pipeline.rs` (cross-module + adversarial-input tests) and
  `rust/examples/blocker_bench.rs` (offline throughput benchmark).
* `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/ROADMAP.md`, `CONTRIBUTING.md`
  and `LICENSE` added.
* `ferris_core` version now tracks the app version (was 1.0.0 while the app was
  2.7.0, so Settings showed the wrong core version).
* Dead code removed (`easylist::host_part` is now used and tested,
  `parse_rules_json`, `webstore::store_detail_url`), `tools/__pycache__` deleted.
