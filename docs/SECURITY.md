# Security model and reporting

## Reporting a vulnerability

Open a private security advisory on `github.com/4tea7/rust-browser`
(*Security → Report a vulnerability*), or email the maintainer listed in the repo
profile. Please do not file a public issue for anything exploitable. We aim to
acknowledge within 72 hours and to ship a fix or mitigation within 14 days.

Supported versions: the latest `v2.x` release and `main`.

## Threat model

The browser assumes **web content is hostile** and **installed extensions are
user-trusted but not vetted**. It does not defend against a compromised device,
a malicious keyboard, or a root-level attacker.

### What the core enforces

| Area | Implementation | Notes |
| --- | --- | --- |
| Scheme policy | `url_engine::resolve_input` | `javascript:`/`vbscript:`/`blob:` typed into the omnibox become a search — never executed. `about:`/`data:`/`file://` are passed through for internal use. |
| Cleartext warnings | `security::is_cleartext_public` | public `http://` is flagged; loopback/RFC1918/CGNAT/link-local are not. |
| HTTPS-first | `url_engine::upgrade_to_https` | upgrades public hosts, never LAN/loopback (a router admin page has no `:443`). |
| Download warnings | `security::dangerous_extension` | 18 executable/installer extensions. |
| Phishing heuristics | `security::suspicious_reason` | punycode+brand mixing, Cyrillic/Greek lookalikes, public IP literals, deep subdomains. Private hosts are exempt. |
| Tracker blocking | `blocker`, `easylist`, `dnr` | host-suffix/path lists plus compiled EasyList/EasyPrivacy rules. |
| Extension isolation | `extension::match_pattern`, `extension_can_access` | content scripts only run on declared matches; MV3 only. |

### FFI safety

* Every JNI export is wrapped in `crash_guard` (`catch_unwind`): a panic returns a
  safe default instead of aborting the process. The release profile does not set
  `panic = "abort"`.
* `tools/check-jni.py` fails CI if the exported symbols and the Kotlin
  `external fun` declarations diverge (a renamed export would otherwise surface
  as an `UnsatisfiedLinkError` swallowed at runtime), and if any `unsafe` block
  appears in `rust/src`.
* Strings crossing the boundary are UTF-8; invalid sequences degrade to `""`
  rather than panicking. Release builds keep `overflow-checks` on.

### Data that leaves the device

* Nothing, by default. There is **no** telemetry, crash reporting or analytics.
* Filter lists are fetched over HTTPS from the URLs the user configures.
* Favicons are loaded from the site itself (`https://<host>/favicon.ico`). Earlier
  builds used Google's favicon service, which leaked every visited host to Google;
  that is fixed and covered by a regression test.
* Chrome Web Store installs hit `clients2.google.com` for the signed CRX3,
  exactly as a desktop Chrome install would.

### Extension permissions

Extensions are installed from the Chrome Web Store (CRX3 signature checked in
`engine/WebStoreInstaller.kt` with `java.security`) or from a bundled sample set.
Content scripts are matched server-side (Rust) and injected by the host; MV3
service workers run in a dedicated WebView host
(`engine/ExtensionWorkerHost.kt`) rather than on a real ServiceWorker thread, so
they cannot outlive the browser.

## Hardening checklist for contributors

1. No `unwrap()`/`expect()`/`panic!()` in library code (enforced by
   `Cargo.toml` `[workspace.lints]`; tests are exempt).
2. No `unsafe` (enforced by `tools/check-jni.py`).
3. No new network destinations without a note in this file.
4. New parsing code needs an adversarial-input test — see
   `rust/tests/pipeline.rs::adversarial_inputs_never_panic`.
5. Never interpolate untrusted text into HTML without escaping (see
   `history::bookmarks_to_html` and the error page in `WebViewClients.kt`).
