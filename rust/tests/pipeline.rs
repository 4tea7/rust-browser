//! Cross-module integration tests.
//!
//! The unit tests next to each module prove that module in isolation; these
//! exercise the seams the browser actually depends on:
//!
//! * omnibox text → URL → request type → blocker → DNR → extension injection;
//! * `EasyList` text → compiled DNR rules → per-request decision;
//! * robustness: a deterministic corpus of adversarial/long/Unicode inputs must
//!   never panic (the FFI boundary aborts the app on a panic, so this is the
//!   regression net for that class of bug).

use ferris_core::{
    blocker, dnr, easylist, extension, history, palette, security, settings, tab_manager,
    url_engine,
};

/// Deterministic xorshift — no dev-dependency, no flaky seeds.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() as usize) % items.len()]
    }

    fn ascii(&mut self, max: usize) -> String {
        let n = (self.next() as usize) % max;
        (0..n)
            .map(|_| {
                let c = (self.next() % 96) as u8 + 32;
                char::from(c)
            })
            .collect()
    }
}

#[test]
fn omnibox_to_decision_pipeline() {
    // 1. The user types something that is clearly a URL.
    let url = url_engine::resolve_input(
        "ads.doubleclick.net/pixel.js",
        url_engine::DEFAULT_SEARCH_TEMPLATE,
    );
    assert_eq!(url, "https://ads.doubleclick.net/pixel.js");

    // 2. The host is on the built-in suffix list, so it never reaches the network.
    assert!(blocker::should_block_request(&url));

    // 3. A benign resource is allowed through the heuristics…
    let benign = "https://cdn.example.com/app.js";
    assert!(!blocker::should_block_request(benign));

    // 4. …and through the declarativeNetRequest engine when no rule matches.
    dnr::set_rules("[]");
    dnr::set_filters("[]");
    assert_eq!(dnr::decide(benign, "script", "https://example.com"), "");

    // 5. Security heuristics agree that it is a normal page.
    assert_eq!(security::dangerous_extension(benign), "");
    assert_eq!(security::suspicious_reason(benign), "");
    assert!(!security::is_cleartext_public(benign));
}

#[test]
fn easylist_compiles_into_live_dnr_rules() {
    // A miniature EasyPrivacy-shaped list, including the shapes that v2.7.0 got
    // wrong: a scriptlet, a scoped cosmetic rule and an exception.
    let list = r"
! Title: test list
[Adblock Plus 2.0]
||tracker.example^$script,third-party
||analytics.example^
@@||analytics.example/collect^$domain=news.example
example.com##.scoped-promo
##+js(abort-on-property-read, foo)
##.generic-ad-slot
/banner/*/300x250^$image
";

    let parsed: serde_json::Value = serde_json::from_str(&easylist::parse_list(list)).unwrap();
    let rules = parsed["rules"].to_string();
    assert_eq!(parsed["network"], 4, "four network rules survive");
    assert_eq!(parsed["cosmetic"], 3);
    assert_eq!(parsed["cosmetic_scoped"], 1);

    let installed = dnr::set_filters(&rules);
    assert_eq!(installed, 4);

    // Blocked by the compiled list.
    assert_eq!(
        dnr::decide(
            "https://tracker.example/pixel",
            "script",
            "https://news.example/"
        ),
        "block"
    );
    // Wrong resource type: the $script restriction is honoured.
    assert_eq!(
        dnr::decide(
            "https://tracker.example/pixel",
            "image",
            "https://news.example/"
        ),
        ""
    );
    // The `@@` exception wins for its initiator domain.
    assert_eq!(
        dnr::decide(
            "https://analytics.example/collect",
            "script",
            "https://news.example/"
        ),
        ""
    );
    // …but not for anyone else.
    assert_eq!(
        dnr::decide(
            "https://analytics.example/collect",
            "script",
            "https://other.example/"
        ),
        "block"
    );

    // Cosmetics: the generic selector is kept, the scriptlet is not.
    let css = easylist::cosmetic_css(list);
    assert!(css.contains(".generic-ad-slot"));
    assert!(!css.contains("+js("));
    assert!(!css.contains(".scoped-promo"));

    dnr::set_filters("[]");
}

#[test]
fn extension_injection_end_to_end() {
    let manifests = r#"[
        {"id":"cjpalhdlnbpafiamejdnhcphjbkeiagm",
         "manifest":{"manifest_version":3,"name":"uBlock","version":"1.0",
            "host_permissions":["https://*/*"],
            "content_scripts":[{"matches":["https://*/*"],"js":["content.js"],
                                "css":["content.css"],"run_at":"document_start",
                                "all_frames":true,"world":"MAIN"}]}}
    ]"#;

    // Manifest validation accepts MV3 and reports the surfaces the host needs.
    let parsed = extension::parse_manifest(
        r#"{"manifest_version":3,"name":"uBlock","version":"1.0","action":{"default_popup":"popup.html"}}"#,
    )
    .unwrap();
    assert_eq!(parsed.name, "uBlock");
    assert_eq!(
        parsed.action.unwrap().default_popup.as_deref(),
        Some("popup.html")
    );

    let url = "https://example.com/page";
    assert!(extension::match_pattern("https://*/*", url));
    assert!(extension::extension_can_access(
        r#"{"manifest_version":3,"name":"x","host_permissions":["https://*/*"]}"#,
        url
    ));

    let injections = extension::injections_for_url(manifests, url);
    assert_eq!(injections.len(), 1);
    assert_eq!(
        injections[0].extension_id,
        "cjpalhdlnbpafiamejdnhcphjbkeiagm"
    );
    assert_eq!(injections[0].js_files, vec!["content.js"]);
    assert_eq!(injections[0].run_at, "document_start");
    assert!(injections[0].all_frames);
    assert_eq!(injections[0].world, "MAIN");

    // Nothing is injected into non-web documents.
    assert!(extension::injections_for_url(manifests, "file:///etc/hosts").is_empty());
}

#[test]
fn tabs_history_and_settings_survive_a_session() {
    let mut tabs = tab_manager::TabManager::default();
    let a = tabs.create("https://example.com".into(), false, 1_000);
    let b = tabs.create("https://private.example".into(), true, 2_000);
    assert_eq!(tabs.private_count(), 1);
    assert_eq!(tabs.active_id, Some(b));
    tabs.activate(a, 3_000);
    assert_eq!(
        tabs.active().unwrap().favicon_url,
        "https://example.com/favicon.ico"
    );

    let mut hist = history::HistoryStore::new();
    hist.record("https://example.com", "Example", 1_000, false);
    hist.record("https://private.example", "Private", 2_000, true);
    assert_eq!(hist.len(), 1, "private visits are never recorded");
    assert_eq!(hist.suggest("exam", 5).len(), 1);

    let s = settings::Settings {
        homepage: "https://example.org".into(),
        js_enabled: false,
        ..settings::Settings::default()
    };
    let round_tripped = settings::Settings::from_json(&s.to_json());
    assert_eq!(round_tripped.homepage, "https://example.org");
    assert!(!round_tripped.js_enabled);
}

#[test]
fn accent_colour_is_stable_for_the_same_pixels() {
    let mut rgba = Vec::new();
    for i in 0..64u8 {
        rgba.extend_from_slice(&[i * 4, 255 - i * 3, 128, 255]);
    }
    let first = palette::dominant_hex(&rgba);
    for _ in 0..8 {
        assert_eq!(palette::dominant_hex(&rgba), first);
    }
    assert!(palette::luminance(&first).is_some());
}

#[test]
fn adversarial_inputs_never_panic() {
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    let seeds = [
        "https://example.com/",
        "http://192.168.0.1/",
        "https://münchen.de/straße?q=😀",
        "data:text/html,<script>alert(1)</script>",
        "javascript:alert(1)",
        "file:///data/local/tmp/x",
        "//cdn.example.com/x.js",
        "",
        "?",
        "::::",
        "https://[::1]:8080/x",
        "xn--80ak6aa92e.com",
    ];

    // Compile a filter set once, then hammer decide() with mutated inputs.
    let list = "||tracker.example^\n##.ad\n/banner/*/300x250^$image\nexample.com##.x\n";
    dnr::set_filters(&easylist::parse_list(list));
    dnr::set_rules(
        r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example^"}}]"#,
    );

    for _ in 0..3_000 {
        let base = (*rng.pick(&seeds)).to_string();
        let noise = rng.ascii(48);
        let url = format!("{base}{noise}");

        let resolved = url_engine::resolve_input(&url, url_engine::DEFAULT_SEARCH_TEMPLATE);
        let _ = blocker::should_block_request(&resolved);
        let _ = security::dangerous_extension(&resolved);
        let _ = security::suspicious_reason(&resolved);
        let _ = security::is_cleartext_public(&resolved);
        let _ = dnr::decide(&resolved, "script", &base);
        let _ = extension::match_pattern("*://*/*", &resolved);
        let _ = extension::injections_for_url("[]", &resolved);
        let _ = url_engine::extract_domain(&resolved);
        let _ = url_engine::favicon_url(&resolved);
        let _ = palette::dominant_hex(url.as_bytes());
    }

    // Very long inputs: matcher must stay linear, not blow the stack.
    let long = format!("https://x.example/{}", "a".repeat(20_000));
    let _ = dnr::decide(&long, "script", "https://x.example/");
    let _ = blocker::should_block_request(&long);
    let _ = url_engine::resolve_input(&long, url_engine::DEFAULT_SEARCH_TEMPLATE);

    dnr::set_filters("[]");
    dnr::set_rules("[]");
}

#[test]
fn dnr_rule_cap_is_enforced() {
    // A pathological rule blob must be truncated, not swapped into the process.
    let mut rules = String::from("[");
    for i in 0..(dnr::MAX_RULES + 10) {
        if i > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            r#"{{"id":{i},"action":{{"type":"block"}},"condition":{{"urlFilter":"||h{i}.example^"}}}}"#
        ));
    }
    rules.push(']');
    let installed = dnr::set_rules(&rules);
    assert_eq!(installed, dnr::MAX_RULES);
    let stats: serde_json::Value = serde_json::from_str(&dnr::stats()).unwrap();
    assert_eq!(stats["truncated"], 10);
    dnr::set_rules("[]");
}
