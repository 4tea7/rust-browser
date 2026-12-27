# Architecture

RRF Browser is a **thin Kotlin/Compose host around a Rust policy core** and
Android's Chromium System WebView. Everything that can be decided without
rendering is decided in Rust; the host only moves bytes and pixels.

```
┌─────────────────────────────── Android (Kotlin, Compose) ───────────────────────────────┐
│  MainActivity / BrowserScreen          ui/aero/*  (RRF look)      panels/*               │
│        │                                   │                          │                 │
│        ▼                                   ▼                          ▼                 │
│  web/WebViewClients.kt  ──►  engine/RequestBlocker.kt  ──►  docs: chrome.declarativeNet   │
│        │  shouldInterceptRequest                │            Request subset             │
│        ▼                                        ▼                                       │
│  engine/ExtensionEngine.kt            engine/ExtensionWorkerHost.kt  (MV3 service workers)│
│  engine/FilterLists.kt                engine/WebStoreInstaller.kt   (CRX3 install)        │
└────────┼────────────────────────────────────────────────────────────────────────────────┘
         │  JNI (26 symbols, checked by tools/check-jni.py)
         ▼
┌────────────────────────────── Rust core (`rust/src`) ────────────────────────────────────┐
│ lib.rs          panic-guarded JNI surface, string marshalling                            │
│ url_engine.rs   omnibox → URL, HTTPS-first, hosts, registrable domains, favicons          │
│ blocker.rs      built-in tracker suffix/path lists + cosmetic CSS                         │
│ easylist.rs     Adblock Plus text → DNR rule JSON (+ cosmetic stylesheet)                  │
│ dnr.rs          declarativeNetRequest compile + indexed per-request evaluation            │
│ extension.rs    MV3 manifest parsing, match patterns, injection decisions                 │
│ security.rs     dangerous downloads, homograph/deep-subdomain heuristics, cleartext       │
│ tab_manager.rs  tab lifecycle, private tabs, hibernation, recently-closed stack           │
│ history.rs      visit ranking/suggestions, bookmark HTML export                           │
│ settings.rs     settings model with forward/backward-compatible (de)serialisation          │
│ palette.rs      dominant colour + WCAG luminance/contrast for adaptive chrome              │
│ webstore.rs     store URL → extension id, CRX3 update-check URL (per ABI)                  │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

## Why this split

* **Compliance for free.** Rendering is Chromium; EME/Widevine, WebGPU, CSS and
  JS engine behaviour are exactly Chrome's, so the browser does not rot with
  every spec change.
* **Testable policy.** Every rule above is a pure function tested on the host
  (`cargo test`, no emulator). 108 tests, ~4 ms.
* **Small APK.** `opt-level="z"` + LTO + `strip` keeps the `.so` in the low
  hundreds of KB; the Rust side has two dependencies (`jni`, `serde_json`).

## Request path (the hot path)

1. `WebViewClient.shouldInterceptRequest` (a WebView **network** thread).
2. Built-in heuristics: `FerrisNative.nativeShouldBlockRequest` (host suffixes
   and tracker paths), skipped for main-frame and per-site opt-outs.
3. Extension rules: `RequestBlocker.decide` → `dnr::decide`, which evaluates
   extension rules first, then the compiled filter lists. A Rust `allow` rule
   overrides the filter lists.
4. `"block"` → empty `WebResourceResponse`; `"redirect:<url>"` → main-frame
   navigation is re-issued, subresource redirects fall back to a block (a
   `WebResourceResponse` cannot express a redirect to WebView).
5. Response callbacks then inject content scripts (`extension::injections_for_url`)
   and the cosmetic stylesheet.

### Blocking-engine design notes

* **Indexed, not linear.** Rules are bucketed by host anchor (`||domain`) and by
  the first three bytes of their longest literal; a request visits only buckets
  it can match. `cargo run --release --example blocker_bench` prints the
  numbers; the miss path is single-digit microseconds on an EasyList-sized set.
* **Fail closed on unknown narrowing conditions.** A rule using
  `requestMethods`, `excludedResourceTypes`, `tabIds`, `topDomains`,
  `responseHeaders` (or any key we do not implement) is compiled to
  `Unsupported` and counted in `dnr::stats()`. Ignoring them would widen the rule
  and over-block.
* **Unrepresentable redirects are unsupported too.** `redirect.extensionPath`,
  `regexSubstitution` and `transform` cannot be expressed as a URL here, so those
  rules are counted rather than silently turned into blocks.
* **Precedence.** Highest `priority` wins; ties follow Chrome's documented order
  `allow > allowAllRequests > block > upgradeScheme > redirect`, then rule id, so
  the outcome never depends on evaluation order.
* **`allowAllRequests` propagates only one frame deep** (the frame's own
  document). Subresource inheritance is a roadmap item.

## Ad-blocking data flow

```
EasyList/EasyPrivacy text ──easylist::parse_list──► DNR JSON ├─► dnr::set_filters ─► index
                                                             └─► cosmetic_css ─► <style> injection
Extension static/dynamic/session rules (Kotlin JSON) ──────► dnr::set_rules ─────► index
```

`easylist::cosmetic_css` emits **generic** selectors only. Domain-scoped rules
(`example.com##.promo`) need the page host at match time; `parse_list` counts
them as `cosmetic_scoped` so the UI can be honest and the roadmap tracks the
follow-up.

## Settings and state

* Rust owns the *model* (`settings::Settings`), Kotlin owns persistence
  (DataStore). Parsing uses `#[serde(default)]`, so a settings blob from an older
  build keeps every field it does understand and only defaults the new ones.
* `dnr` keeps compiled rule sets + indexes behind an `RwLock`: many request
  threads share the read path; writes happen when an extension is installed.
* Tab and history state live in the Kotlin layer (needed for Compose snapshot
  state); the Rust models exist so ranking/lifecycle rules stay testable.

## Failure modes

* A panic in Rust is caught at the JNI boundary (`crash_guard`) and returns a
  safe default: `false` (don't block), `""` (no decision), `0` (no rules). The
  release profile deliberately does **not** use `panic = "abort"`.
* A missing `.so` makes every `external fun` throw `UnsatisfiedLinkError`; the
  `*Safe` wrappers fall back to conservative Kotlin implementations so the UI
  still works (that is also how JVM unit tests run).
* A poisoned lock is recovered (`PoisonError::into_inner`) instead of failing
  open, which would silently stop blocking mid-session.

## Extension surface (MV3)

Implemented: `manifest.json` parsing and validation (MV3 only), `matches` /
`exclude_matches` / `include_globs` / `exclude_globs` / `all_frames` / `run_at` /
`world`, host permission checks, storage + runtime + tabs messaging shims
(`android/app/src/main/assets/mv3/*.js`), service-worker host, popup rendering,
CRX3 install from the Chrome Web Store.

Known gaps (roadmap): `declarativeNetRequest.rule_resources` (static rule files
shipped inside the CRX), MAIN-world injection plumbing in the host, and
`web_accessible_resources` rewriting.
