# RRF Browser — full-project audit (v2.7.0)

Scope: `rust/src` (2 963 lines, the native core) and the Kotlin/Compose host
(`android/app/src/main/java/com/ferris/browser`, 11 350 lines), plus tooling, CI,
tests and docs.

Everything below was **measured**, not guessed: every finding names the file and
line, and the baseline numbers come from the commands in §0.

Severity: **P0** = crash / data loss / security · **P1** = wrong behaviour or
broken feature · **P2** = performance, API design, maintainability ·
**P3** = polish / hygiene.

---

## 0. Baseline (before any change)

| Check | Result |
| --- | --- |
| `cargo build --release` | ok — 3 m 43 s, **3 warnings** |
| `cargo test` | **59 passed, 0 failed**, unit tests only |
| `cargo clippy --all-targets -- -D warnings` | **fails: 7 errors** |
| `cargo fmt --check` | not runnable before this audit (rustfmt not installed) |
| `rust/tests/` (integration) | **absent** |
| doctests | **0** |
| benches / fuzz targets | **absent** |
| Kotlin unit tests | 1 file (`engine/Crx3Test.kt`, 182 lines) for 11 350 lines of host code |
| CI gates | `cargo test`, JS shim tests, APK build — **no fmt, no clippy, no lint config** |

The 7 clippy errors (all fixed in this pass, see §11):

```
rust/src/dnr.rs:313    private type `Filter` in public API (`Rule::filter`)
rust/src/easylist.rs:57  function `host_part` is never used
rust/src/webstore.rs:89  function `store_detail_url` is never used
rust/src/lib.rs:320      items after a test module
rust/src/dnr.rs:93       manual char comparison
rust/src/easylist.rs:60  manual char comparison
rust/src/lib.rs:304      manual `Option::map` (unwrap_or_default shape)
rust/src/lib.rs:325      assertion is const-true (`VERSION` is a const)
```

---

## 1. P0 — crash / data-loss class

### 1.1 `nativeCosmeticCss` is a stub that always returns NULL
`rust/src/lib.rs:196-202`

```rust
pub extern "system" fn Java_..._nativeCosmeticCss() -> jstring {
    // No env needed for a constant; use a thread-local JNIEnv lookup is not
    // possible here, so this export is intentionally omitted from JNI and
    // the CSS is exposed via nativeCosmeticCssWithEnv below.
    std::ptr::null_mut()
}
```

* The comment refers to a `nativeCosmeticCssWithEnv` export **that does not exist**.
* The Kotlin side declares it non-null and only catches `UnsatisfiedLinkError`
  (`FerrisNative.kt:61-64`), so the call succeeds and yields `null`.
* `WebViewClients.kt:257-259` uses it as the fallback stylesheet whenever the
  filter lists are not installed (the default state), so **cosmetic ad hiding
  silently never happens**, and `JSONObject.quote(null)` injects the CSS text
  `null` into the page.
* The CSS already exists as `blocker::COSMETIC_CSS` and is never used from JNI.

**Fix:** take the `JNIEnv` parameter and return `blocker::COSMETIC_CSS`.

### 1.2 Panics abort the whole app process; no JNI panic guard
`Cargo.toml:17` (`panic = "abort"`), all exports in `rust/src/lib.rs`

`panic = "abort"` makes any panic inside a `#[no_mangle] extern "system"` call a
**hard process abort** — the WebView thread takes the browser down with it, with
no Java stack trace and no crash dialog. Meanwhile the code relies on slicing
that is only *incidentally* safe:

* `dnr.rs:169` `text[si..]`, `dnr.rs:130-150` `text[from..]`
* `easylist.rs:52` `&line[..i]`, `security.rs:26` `file[dot + 1..]`
* `url_engine.rs:63` `&host_only[dot + 1..]`, `url_engine.rs:118` `&url[7..]`

None of these are exercised by non-ASCII input in the test suite, and there is
no fuzz target.

**Fix:** guard every export with `catch_unwind` and return a safe default, drop
`panic = "abort"` from the release profile (it also prevents the guard from
working), and add property/fuzz-style tests over random UTF-8 byte soup.

### 1.3 Settings are wiped on any schema change
`rust/src/settings.rs:39-46`

```rust
pub fn from_json(json: &str) -> Self { serde_json::from_str(json).unwrap_or_default() }
```

No `#[serde(default)]` anywhere on the struct. The moment one field is added,
renamed or re-typed, **every existing install silently loses all settings** and
reverts to defaults. `to_json` has the same all-or-nothing failure (`"{}"`), and
`validate_search_template` — the only validation the module owns — is never
called by anything.

**Fix:** `#[serde(default)]` on the struct, validate on load, and keep the
unparsable-fields recovery path.

### 1.4 Private / LAN addresses are force-upgraded to HTTPS
`rust/src/url_engine.rs:87-99`, asserted by the test at `url_engine.rs:236`

```rust
assert_eq!(resolve_input("192.168.1.1/admin", DEFAULT_SEARCH_TEMPLATE), "https://192.168.1.1/admin");
```

A bare private IP or `.lan`/`.local` host has no HTTPS listener in virtually
every home network, so typing a router address **always fails to load**. The
`is_local_or_private` helper that would prevent this already exists three
functions down.

**Fix:** skip the upgrade for local/private hosts, and correct the test.

### 1.5 Bookmark export is not escaped
`rust/src/history.rs:105-118`

```rust
let title = b.title.replace('&', "&amp;").replace('<', "&lt;");
... <DT><A HREF=\"{}\" ...  b.url  // ← unescaped
```

URLs go into an HTML attribute raw, so a bookmark whose URL contains `"` breaks
the export (and injects markup); titles are missing `>`/`"` escaping.

**Fix:** escape both attributes; covered by a new test.

---

## 2. P1 — ad-blocking correctness

### 2.1 Three "blocked host" rules can never match
`rust/src/blocker.rs:29,30,36`

```rust
"pinterest.com/pin/create",   // contains a path
"linkedin.com/trk",           // contains a path
"clearcode detect",           // contains a space
```

Matching is `host == suffix || host.ends_with(".suffix")`, so these entries are
dead weight — advertised protection that does nothing. `t.co` and
`platform.twitter.com` are fine (hosts).

**Fix:** move path-shaped entries to `BLOCKED_PATH_FRAGMENTS`, drop the typo, and
add a unit test asserting no suffix contains `/` or a space.

### 2.2 Scriptlet rules leak into the cosmetic stylesheet
`rust/src/easylist.rs:230-283`

`##+js(abort-on-property-read, foo)` contains `##`, so it is treated as a
cosmetic rule; after stripping `##` the selector is
`+js(abort-on-property-read, foo)`, and `is_safe_selector` (`:269`) allows `+`,
`(`, `)`, `,` and space. The result is emitted into the stylesheet as an invalid
selector `+js(...){display:none!important}` — garbage CSS on every page. Real
uBO lists are full of scriptlets.

**Fix:** reject scriptlet/adguard shapes (`##+js(`, `#@#`, `#?#`, `#$#`,
`#%#`) before the selector checks; test it.

### 2.3 `redirect` rules without a plain URL silently become blocks
`rust/src/dnr.rs:491-495`

```rust
ActionKind::Redirect => match &r.redirect {
    Some(u) if !u.is_empty() => Decision::Redirect(u.clone()),
    _ => Decision::Block,     // ← extensionPath / regexSubstitution / transform land here
},
```

Chrome's `redirect.extensionPath` is what *every* redirect-style MV3 extension
uses (all bundled pages, `web_accessible_resources` redirects). Blocking instead
of redirecting is the worst possible failure mode: the page loses a resource
that the extension was trying to fix.

**Fix:** treat unrepresentable redirects as `Unsupported` and count them in
`stats()` so the UI can show "N rules unsupported" honestly.

### 2.4 Unknown *narrowing* conditions are ignored → over-blocking
`rust/src/dnr.rs:349-401`

`Rule::parse` reads only the keys it knows. A rule with
`"requestMethods": ["post"]`, `"excludedResourceTypes"`, `"tabIds"`,
`"topDomains"`, `"responseHeaders"` or `"excludedTopDomains"` therefore matches
*far more* than it should — for `requestMethods` the difference between "block
tracking POSTs" and "block every tracking request".

**Fix:** whitelist known keys; any key that narrows matching makes the rule
`Unsupported` (fail closed, visible in stats).

### 2.5 `allowAllRequests` / equal-priority ordering is only half-implemented
`rust/src/dnr.rs:452-478`

Chrome's documented equal-priority precedence is
`allow > allowAllRequests > block > upgradeScheme > redirect`; the code only
distinguishes "allow-ish" from "everything else", so a `block` at priority 5
beats an `allowAllRequests` at priority 5 (wrong) and `upgradeScheme` vs
`redirect` ties are arbitrary (first rule wins). `AllowAllRequests` also has no
per-frame state, so subresources of an allowed frame are still blocked.

**Fix:** implement the full ordering; document the missing `allowAllRequests`
propagation in `docs/ARCHITECTURE.md`.

### 2.6 `EasyList` `$domain=` scoping is dropped for cosmetic rules
`rust/src/easylist.rs:222-266`

Every `example.com##.promo` rule is discarded, which is why "some sites still
show ads". The doc comment above the function is garbled mid-sentence ("…are
emitted as `body[data-rrf-host~=…]` prefixed rules is *not* possible in a static
sheet"), so it reads like unfinished work.

**Fix (this pass):** keep the documented limit but make it explicit and counted
(`cosmetic_scoped` counter in `parse_list`), fix the comment. Per-page scoped
hiding is tracked as follow-up work in the roadmap.

### 2.7 `extract_domain` ignores the public suffix list
`rust/src/url_engine.rs:170-181`

`example.co.uk` → `co.uk`; `a.b.github.io` → `github.io`. Anything that groups,
allow-lists or displays "the site" gets the wrong answer for every
multi-label suffix.

**Fix:** ship a compact suffix table for the common second-level suffixes and
test the top cases.

### 2.8 `favicon_url` sends every visited host to Google
`rust/src/url_engine.rs:147-153`

```rust
format!("https://www.google.com/s2/favicons?domain={host}&sz=64")
```

`Tab::new` (`tab_manager.rs:27`) computes it for every tab. In a privacy-focused
browser this is a silent telemetry channel to Google for the full browsing set,
and it breaks offline/LAN pages.

**Fix:** use the site's own `/favicon.ico`, expose the Google lookup only as an
opt-in fallback constant.

---

## 3. P1 — other wrong behaviour

| # | Where | Problem | Fix |
| --- | --- | --- | --- |
| 3.1 | `tab_manager.rs:41` | `#[derive(Default)]` leaves `next_id = 0` while `new()` starts at 1 → `TabManager::default()` hands out id 0 and duplicates the first tab's id in tests/restores | implement `Default` via `new()` |
| 3.2 | `tab_manager.rs:96` | `closed_stack` is unbounded — a long session keeps every closed tab (and its strings) alive | cap (e.g. 25, matching the UI's "recently closed") |
| 3.3 | `palette.rs:11-27` | `max_by_key` over a `HashMap` → ties resolve by hash order, so the same image yields different accent colours run to run | deterministic tie-break on the packed key |
| 3.4 | `palette.rs:30` | `luminance()` returns `0.0` for invalid input, indistinguishable from `#000000` | return `Option<f64>` |
| 3.5 | `security.rs:80-83` | every IP-literal host is flagged as phishing, including `192.168.1.1` (router admin) | skip private/loopback |
| 3.6 | `webstore.rs:79-85` | `crx_download_url` hardcodes `os=android&arch=arm64` although armv7/x86_64 `.so`s ship | take the ABI as a parameter |
| 3.7 | `history.rs:48-71` | `suggest("")` clones the whole list; every query lowercases every URL and title; no entry cap | borrow + capped store |
| 3.8 | `extension.rs` | `world: "MAIN"`, `match_about_blank`, `match_origin_as_fallback` are not modelled, and `web_accessible_resources`/`permissions` are parsed but never enforced → extensions that need the page world silently break | model the fields, degrade visibly |
| 3.9 | `extension.rs:170` | `<all_urls>` only covers http/https (Chrome also covers `file:`, `ftp:`) | documented parity gap |
| 3.10 | `url_engine.rs:104` | `data:` and `file://` typed into the omnibox are handed to the WebView verbatim (phishing surface, local file reads) — the allowlist is implicit | explicit scheme policy + test |

---

## 4. P2 — performance

Every request in the browser goes through `shouldInterceptRequest`, so constant
factors here are user-visible.

1. **Per-comparison allocations on the hot path**
   `blocker.rs:77` and `dnr.rs:314` and `extension.rs:138` all do
   `host.ends_with(&format!(".{suffix}"))` — that is one heap allocation *per
   suffix per rule per request*. With 100 k rules this is millions of
   allocations per page load.
   → compare with `strip_suffix`/byte slicing.
2. **No prefilter or index in `dnr::decide`** (`dnr.rs:584`): the engine walks
   the entire rule set linearly and runs a backtracking matcher for each rule.
   An EasyList install is ~90 k rules.
   → add a first-literal/host index and a fast-path prefilter.
3. **Backtracking matcher is exponential in the worst case**
   `dnr.rs:157` tries every start offset and `Tok::Star` recurses into every
   suffix (`dnr.rs:184-197`): a pattern like `a*b*c*d*e` on a long URL explodes.
   → memoised/iterative matcher with a visited set.
4. **A single global `Mutex` is held for the whole evaluation** (`dnr.rs:518`):
   all WebView network threads serialise on it, and a poisoned lock silently
   disables blocking (fails open).
   → `RwLock` + lock-free read path (`arc-swap`-style), fail-open but *logged*.
5. **Unbounded compiled rule set**: no `MAX_RULES`, no dedup, and each `Rule`
   carries five `Vec<String>`s (usually empty) plus a `Vec<Tok>` → tens of MB
   for a full filter list.
6. **`injections_for_url` re-parses all manifests on every navigation**
   (`extension.rs:250-278`): `serde_json` over every installed manifest per page
   load, per frame.
7. **`cargo` profile**: `opt-level = "z"` optimises a matcher hot path for size.
   Worth measuring vs `3` now that `strip`/LTO keep the `.so` small anyway.
8. **`glob_match`** (`extension.rs:140`) allocates two `Vec<char>` per call, and
   it is called per pattern per content script per navigation.

---

## 5. P2 — API and type design

1. `dnr::Rule::filter` is `pub` while `Filter` is private — the type is unusable
   outside the crate and clippy rejects it (`dnr.rs:313`). Make the field
   private (done) and expose a `matches()` method instead.
2. Stringly-typed decisions: `decide()` returns `""` / `"block"` /
   `"redirect:<url>"` (`dnr.rs:584`), parsed again in Kotlin. `Decision` already
   exists — serialize *that* and delete the string protocol on both sides later.
3. Error flattening at the FFI boundary: `jstr_to_string` (`lib.rs:38`) turns
   invalid UTF-8 and JNI failures into `""`, and `string_to_jstring` returns
   `null` for `String` — indistinguishable from a legitimate empty answer. Every
   export that can fail should have an explicit sentinel or a `Result` shaped
   response.
4. No `#[must_use]` on the pure decision functions (`should_block_request`,
   `dangerous_extension`, `suspicious_reason`, `match_pattern`, …) — ignoring
   the answer is always a bug.
5. `settings::Settings` has all-`pub` fields and no invariants; `dark_mode`,
   `accent_seed` and `homepage` are never validated.
6. Dead code: `easylist::host_part` (test-only), `easylist::parse_rules_json`
   (unused, and it re-parses its own JSON output), `webstore::store_detail_url`
   (unused). All three removed.
7. Global state has no per-extension removal: `set_rules` replaces everything, so
   unloading one extension forces a full re-push of all rules from Kotlin.

---

## 6. P2 — tests

* **59 unit tests, 0 integration tests, 0 doctests, 0 benches, 0 fuzz targets.**
  Every test lives in `#[cfg(test)] mod tests` next to the code it tests; nothing
  exercises two modules together (the JNI shim, the full omnibox→block→inject
  pipeline, the EasyList→DNR→decide path).
* `dnr` tests mutate the **process-global** store
  (`dnr.rs:extension_allow_overrides_builtin_filters`,
  `dnr.rs:set_rules_replaces_and_counts`) while `cargo test` runs tests in
  parallel → order-dependent flakes the moment a third test touches the store.
* `lib.rs:325` `assert!(!VERSION.is_empty())` is const-true: a test that can
  never fail.
* No test covers non-ASCII / emoji / NUL input to any matcher, no test for
  `catch_unwind` behaviour, no boundary tests for `Star` patterns.
* Kotlin: one 182-line test file covering CRX3 parsing, for 11 k lines of host
  code; `RequestBlocker`, `FilterLists`, `ExtensionWorkerHost` and the
  `WebViewClient` blocking path are untested.

---

## 7. P3 — tooling, CI, repo hygiene

1. CI runs `cargo test` only — **no `cargo fmt --check`, no `cargo clippy -D
   warnings`** (`  .github/workflows/android.yml`). This is why 7 clippy errors
   and 3 dead functions survived to v2.7.0.
2. No `rust-toolchain.toml`; CI uses `dtolnay/rust-toolchain@stable` (floating),
   so a new stable can break the build on someone else's PR.
3. No `[lints]` table, no crate-level `#![deny(...)]`, no `clippy.toml`, no
   repo `rustfmt.toml` — lint policy lives nowhere.
4. `ferris_core` is **v1.0.0** while the app is v2.7.0 (versionCode 19, tag
   `v2.7.0`), so the settings sheet advertises "Rust core: v1.0.0"
   (`SettingsPanel.kt:199`).
5. No `docs/ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`;
   `docs/` contains one 938-line HTML mock. No `LICENSE` file despite
   `license = "MIT"` in both manifests.
6. `tools/__pycache__/` is committed; three one-off Python scripts
   (`extract_panels.py`, `kotlin_balance.py`, `move_member.py`) have no README and
   are dead weight in the tree.
7. No dependency automation/audit (`cargo-deny`, `cargo-audit`, Dependabot).
8. No coverage gate; no androidTest instrumentation tests.
9. No CI check that the exported JNI symbol set still matches
   `FerrisNative.kt`'s `external fun` list — a renamed export becomes an
   `UnsatisfiedLinkError` swallowed by `catch (_: Throwable)` at runtime.

---

## 8. P2 — Android host

| # | Where | Problem |
| --- | --- | --- |
| 8.1 | `web/WebViewClients.kt:262-268` | `onReceivedError` interpolates `error.description` and `request.url` into HTML with no escaping → markup injection into the error page |
| 8.2 | `rust/FerrisNative.kt:61-64` | fallback wrapper catches only `UnsatisfiedLinkError`; a null return (see 1.1) flows into the page |
| 8.3 | `engine/FilterLists.kt:92-112` | `catch (_: Throwable)` around native calls hides native crashes and OOM; the UI then reports "0 rules" as if the list was empty |
| 8.4 | `web/WebViewClients.kt:180-190` | subresource `redirect:` decisions are converted to a block (a comment says so) — resource silently missing; no `WebResourceResponse` redirect path |
| 8.5 | `MainActivity.kt` 846 lines, `ui/screens/BrowserScreen.kt` 639 | browser state, WebView plumbing and Compose layout in one unit; no ViewModel/state-holder split, so the screen is not testable off-device |
| 8.6 | `engine/RequestBlocker.kt` 246 | rule JSON is stored as `JSONObject` trees and re-serialised on every push; per-extension removal requires a full recompile |
| 8.7 | whole host | no instrumentation tests, no Jank/lint (`./gradlew lint`) CI step |

---

## 9. Remediation plan (ordered)

**P0 — done in this pass:** 1.1 stub export · 1.2 panic guards + profile ·
1.3 settings migration · 1.4 LAN HTTPS · 1.5 escaping.

**P1 — done in this pass:** 2.1 dead rules · 2.2 scriptlets · 2.3 redirect ·
2.4 unknown conditions · 2.5 priority order · 2.7 suffix list · 2.8 favicon ·
3.1-3.6, 3.9.

**P2 — partly done in this pass:** 4.1 allocations · 4.2/4.3 prefilter +
iterative matcher · 4.4 `RwLock` · 5.1-5.6 · 6 (new tests + benches) ·
7.1-7.5 (CI gates, toolchain pin, lints, docs).

**Follow-ups (tracked in `docs/ROADMAP.md`):** per-page scoped cosmetic
filtering (2.6), `allowAllRequests` frame state (2.5), MAIN-world injection and
`declarative_net_request.rule_resources` (3.8), ViewModel split (8.5),
instrumentation tests (8.7), `arc-swap` for a lock-free rule read path.

---

## 11. Status after the v2.7.1 hardening pass

Every item above was addressed except the ones explicitly deferred to
`docs/ROADMAP.md`. Measured result of this pass:

| Check | Before | After |
| --- | --- | --- |
| `cargo build --release` | ok, **3 warnings** | ok, **0 warnings** |
| `cargo test` | 59 unit tests | **108 tests** (101 unit + 7 cross-module integration) |
| integration tests (`rust/tests/`) | none | `pipeline.rs` — seams + 3 000-case adversarial corpus |
| doctests | 0 | 0 (public API documented; doctests not viable for JNI types) |
| `cargo clippy --all-targets -- -D warnings` | **7 errors** | **clean** |
| `cargo fmt --check` | not runnable / not enforced | **clean, enforced in CI** |
| lint policy | none | `[workspace.lints]` (`unwrap_used`/`expect_used`/`panic` denied) |
| toolchain pin | none | `rust-toolchain.toml` (1.85.1 + clippy + rustfmt) |
| benchmarks | none | `cargo run --release --example blocker_bench` |
| `dnr::decide`, 90 k rules, miss path | **~1 870 µs** | **~4.2 µs** (~440× faster) |
| `dnr::decide`, adversarial path rule | **~515 µs** | **~5.3 µs** |
| `blocker::should_block_request` | ~0.5 µs (allocating per suffix) | ~0.54 µs, allocation-free |
| list compile (90 k lines → engine) | — | ~560 ms + ~370 ms on a desktop host, off the UI thread |
| JNI symbol drift / `unsafe` check | none | `tools/check-jni.py` in CI |
| docs | `ui-preview.html` only | + `ARCHITECTURE`, `SECURITY`, `ROADMAP`, `CHANGELOG`, `CONTRIBUTING`, `AUDIT`, `LICENSE` |
| `ferris_core` version | 1.0.0 (app 2.7.0) | 2.7.1, tracks the app |

### Item-by-item disposition

| Item | Status |
| --- | --- |
| 1.1 `nativeCosmeticCss` stub | **fixed** — returns `blocker::COSMETIC_CSS` |
| 1.2 panic abort / no FFI guard | **fixed** — `crash_guard` on all 26 exports, `panic="abort"` removed, `overflow-checks` on, no-unsafe enforced |
| 1.3 settings wiped on schema change | **fixed** — `#[serde(default)]` + `repair()` |
| 1.4 LAN addresses forced to HTTPS | **fixed** (+ test corrected) |
| 1.5 unescaped bookmark export | **fixed** |
| 2.1 three dead blocker rules | **fixed** (+ table-invariant test) |
| 2.2 scriptlets leaking into CSS | **fixed** |
| 2.3 `redirect` without URL → block | **fixed** — now `Unsupported` + counted |
| 2.4 ignored narrowing conditions | **fixed** — fail closed, `truncated`/`unsupported` in `stats()` |
| 2.5 equal-priority precedence | **fixed** — full Chrome order + rule-id tie-break; `allowAllRequests` frame inheritance → roadmap |
| 2.6 scoped cosmetic rules dropped | **documented + counted** (`cosmetic_scoped`) → roadmap |
| 2.7 `extract_domain` vs public suffix | **fixed** — compact suffix table for common + hosted suffixes; full PSL → roadmap |
| 2.8 Google favicon service | **fixed** — site-local `/favicon.ico` |
| 3.1 `TabManager::default()` id 0 | **fixed** |
| 3.2 unbounded closed-tab stack | **fixed** — capped at 25 |
| 3.3 non-deterministic accent colour | **fixed** — deterministic tie-break |
| 3.4 `luminance` 0.0 ambiguity | **fixed** — `Option<f64>` + `contrast_ratio` |
| 3.5 LAN IPs flagged as phishing | **fixed** |
| 3.6 hardcoded CRX `arch=arm64` | **fixed** — `crx_download_url_with_arch` + `nativeCrxUrlForArch` + device-ABI caller |
| 3.7 history cost / no cap | **fixed** — tiered ranking, no full clone, `MAX_ENTRIES` |
| 3.8 MV3 `world`/globs/`match_about_blank` | **partly** — parsed, reported through `Injection.world`, `include_globs`/`exclude_globs` enforced; MAIN-world injection plumbing → roadmap |
| 3.9 `<all_urls>` scope | **documented** (http/https only by design) |
| 3.10 `data:`/`file:` from the omnibox | **documented + tested scheme policy**; `javascript:`/`vbscript:`/`blob:` blocked from the bar |
| 4.1 per-comparison allocations | **fixed** (blocker, domain lists, extension hosts) |
| 4.2 linear scan per request | **fixed** — host + literal-window index |
| 4.3 exponential backtracking | **fixed** — iterative matcher + linearity test |
| 4.4 global mutex / fail-open poison | **fixed** — `RwLock` + poison recovery |
| 4.5 unbounded rule set | **fixed** — `MAX_RULES` + `truncated` counter |
| 4.6 manifests re-parsed per navigation | **fixed** — parse cache |
| 4.7 `opt-level="z"` for a hot path | **measured** — keep `z` for size; index removed the need for `-O3` |
| 4.8 `glob_match` allocations | **open** (minor; roadmap) |
| 5.x API/type design | **fixed** — private-then-public `Filter`, `#[must_use]`, no dead code, `stats()` reports everything |
| 6 tests | **fixed** — unit + integration + adversarial corpus + deterministic-store guard |
| 7.1–7.9 tooling/CI/docs | **fixed** except coverage gate and instrumentation tests (roadmap) |
| 8.1 unescaped error page | **fixed** |
| 8.2–8.4 host wrappers | **improved** (real CSS now returned, ABI-aware CRX URL); broad `catch (Throwable)` retained deliberately for missing-.so fallbacks |
| 8.5–8.7 ViewModel split, instrumentation tests, `gradlew lint` | **roadmap** |

### Deliberately not changed

* Package name `com.ferris.browser`, app name "RRF Browser" and the "Frisbee"
  terminology — intentional, per product decision.
* `data:` / `file://` passthrough from the omnibox stays (downloads and internal
  pages depend on it); it is now an explicit, documented policy with tests rather
  than an accident.
* `<all_urls>` remains http/https. Extending it to `file:`/`ftp:` would let every
  extension touch local files.
