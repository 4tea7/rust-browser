# Roadmap

Priorities after the v2.7.1 hardening pass. Nothing here is a promise; ordering
reflects user-visible value per unit of risk.

## Next

1. **Per-page element hiding.** `easylist::cosmetic_css` currently emits generic
   selectors only; domain-scoped rules are counted (`cosmetic_scoped`) but not
   applied. Fix: compile scoped selectors into a per-host map and hand the host a
   host-keyed stylesheet at injection time.
2. **`allowAllRequests` frame state.** Propagate an allow decision to a frame's
   subresources (needs the host to pass a frame id through `nativeDnrDecide`).
3. **MAIN-world content scripts.** `world: "MAIN"` is parsed and reported, but the
   host injects into the isolated world only. Needs `WebViewCompat`/CDP injection.
4. **`declarativeNetRequest.rule_resources`.** Static rule JSON shipped inside a
   CRX is not loaded yet, so extensions that rely on it look inert.
5. **Lock-free rule reads.** Replace the `RwLock` with an `arc-swap`-style
   pointer swap so request threads never touch a lock (and extension installs are
   wait-free).

## Quality

6. Instrumentation tests (`androidTest`) for the request-blocking path and the
   extension worker host — the last untested 11 k lines.
7. Split `MainActivity`/`BrowserScreen` state into a ViewModel so screens are
   testable without a device.
8. Coverage reporting in CI (`cargo llvm-cov`, JaCoCo) with a floor.
9. Fuzz targets (`cargo-fuzz`) for `easylist::parse_list`, `dnr::Rule::parse`,
   `url_engine::resolve_input` and `extension::match_pattern`.
10. `cargo-deny` + Dependabot for supply-chain review.

## Nice to have

11. Resource-type-aware cosmetic filtering (`$image`-style exceptions for hides).
12. Import Chrome bookmarks/history (`bookmarks_to_html` already exports).
13. Reader-mode extraction parity with the desktop engine.
