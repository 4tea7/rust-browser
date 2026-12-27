//! Network-level ad & tracker blocker.
//! A compact suffix-list classifier (EasyList-style `||domain^` rules distilled
//! to host suffixes) evaluated in Rust at native speed. The Android layer calls
//! `should_block_request()` from `WebViewClient.shouldInterceptRequest`.
//!
//! Two independent rule tables:
//! * [`BLOCKED_HOST_SUFFIXES`] — matched against the request **host**, label
//!   aligned (`a.b.doubleclick.net` and `doubleclick.net` match, while
//!   `notdoubleclick.net` does not). Entries must be bare host names; a test
//!   enforces that, because a path or a typo in this table silently disables the
//!   rule (v2.7.0 shipped three such dead entries).
//! * [`BLOCKED_PATH_FRAGMENTS`] — matched against the full lowercased URL, for
//!   endpoints that live on otherwise legitimate hosts.

/// Host suffixes that are always blocked (ads, trackers, fingerprinting, social widgets).
#[rustfmt::skip]
pub const BLOCKED_HOST_SUFFIXES: &[&str] = &[
    // Google ads / analytics / tag manager
    "doubleclick.net", "googlesyndication.com", "google-analytics.com",
    "googletagmanager.com", "googleadservices.com", "adservice.google.com",
    "pagead2.googlesyndication.com", "analytics.google.com",
    // Meta / Facebook
    "facebook.net", "connect.facebook.net", "an.facebook.com",
    // Amazon ads
    "amazon-adsystem.com", "aax.amazon-adsystem.com",
    // Microsoft / Bing ads
    "bat.bing.com", "clarity.ms", "c.clarity.ms",
    // Hotjar / Mixpanel / Segment / Amplitude (fingerprinting + analytics)
    "hotjar.com", "static.hotjar.com", "mixpanel.com", "segment.io",
    "segment.com", "amplitude.com", "fullstory.com", "mouseflow.com",
    // Ad networks
    "adsrvr.org", "adnxs.com", "adsafeprotected.com", "pubmatic.com",
    "rubiconproject.com", "openx.net", "criteo.com", "criteo.net",
    "taboola.com", "outbrain.com", "revcontent.com", "mgid.com",
    "smartadserver.com", "yieldlab.net", "adform.net", "adroll.com",
    "quantserve.com", "scorecardresearch.com", "newrelic.com",
    "datadoghq.com", "sentry.io", "bugsnag.com",
    // Social widgets / trackers
    "platform.twitter.com", "snap.licdn.com", "redditmedia.com",
    // Cookie / consent walls
    "cookiebot.com", "cookielaw.org", "trustarc.com", "onetrust.com",
    "cookieyes.com",
    // Known fingerprinting
    "fingerprintjs.com", "fingerprint.com", "threatmetrix.com",
    "deviceprint.net",
    // Crypto miners (legacy but still seen)
    "coinhive.com", "cryptoloot.pro", "minero.cc", "coinimp.com",
];

/// URL path fragments that indicate a tracking/ad endpoint even on a first-party
/// host. Matched case-insensitively against the whole URL.
#[rustfmt::skip]
pub const BLOCKED_PATH_FRAGMENTS: &[&str] = &[
    "/__utm.gif", "/_utm.gif", "/track?", "/tracking?", "/pixel?",
    "/beacon?", "/collect?", "/ads?", "/banner?", "/popunder",
    "/popunder.js", "/adsbygoogle", "/pagead/js/adsbygoogle",
    "/pin/create", "/trk/", "/trk?",
];

fn host_of(url: &str) -> String {
    // Lightweight host extraction without the url crate (called per-request).
    let s = url.trim();
    let after_scheme = s.split("://").nth(1).unwrap_or(s);
    let host_port = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = host_port.split('?').next().unwrap_or(host_port);
    let host = host_port.rsplit('@').next().unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Label-aligned suffix test with no allocation: `host == suffix` or
/// `host ends with ".suffix"`.
fn suffix_matches(host: &str, suffix: &str) -> bool {
    if host.len() == suffix.len() {
        return host == suffix;
    }
    // Byte-wise on purpose: no slicing, so non-ASCII hosts cannot panic here.
    match host.len().checked_sub(suffix.len() + 1) {
        Some(cut) => {
            let bytes = host.as_bytes();
            bytes[cut] == b'.' && &bytes[cut + 1..] == suffix.as_bytes()
        }
        None => false,
    }
}

/// Returns true if a subresource request should be blocked.
#[must_use]
pub fn should_block_request(url: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    // Never block the main frame's own document navigation — only subresources.
    // The caller (shouldInterceptRequest) already distinguishes isForMainFrame.
    for frag in BLOCKED_PATH_FRAGMENTS {
        if lower.contains(frag) {
            return true;
        }
    }
    let host = host_of(url);
    if host.is_empty() {
        return false;
    }
    BLOCKED_HOST_SUFFIXES
        .iter()
        .any(|suffix| suffix_matches(&host, suffix))
}

/// Cosmetic hiding: CSS selectors for common ad slots (injected by Kotlin when enabled).
pub const COSMETIC_CSS: &str = r#"
.ad, .ads, .advert, .advertisement, .banner-ad, .sponsored,
#ad, #ads, #advert, .ad-container, .ad-wrapper, .ad-slot,
[class*="ad-banner"], [class*="advert"], [id*="ad-banner"],
ins.adsbygoogle, .goog-ad, .taboola, .outbrain, .mgid,
[class*="popup"], [class*="popunder"], .cookie-banner, .gdpr-banner
{ display:none !important; visibility:hidden !important; height:0 !important; }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_known_trackers() {
        assert!(should_block_request(
            "https://www.googletagmanager.com/gtag/js?id=G-123"
        ));
        assert!(should_block_request(
            "https://connect.facebook.net/en_US/sdk.js"
        ));
        assert!(should_block_request("https://sub.doubleclick.net/activity"));
        assert!(should_block_request("https://example.com/__utm.gif?v=1"));
    }

    #[test]
    fn allows_normal_content() {
        assert!(!should_block_request("https://example.com/style.css"));
        assert!(!should_block_request("https://cdn.example.com/app.js"));
        assert!(!should_block_request(""));
        assert!(!should_block_request("https://example.com/"));
    }

    #[test]
    fn suffix_match_is_exact_label() {
        // notdoubleclick.net must NOT match doubleclick.net suffix rule
        assert!(!should_block_request("https://notdoubleclick.net/x.js"));
        assert!(should_block_request("https://a.b.doubleclick.net/x.js"));
    }

    #[test]
    fn every_host_suffix_is_a_bare_host() {
        // v2.7.0 shipped path-shaped and malformed entries that could never
        // match a host: they looked like protection but blocked nothing.
        for s in BLOCKED_HOST_SUFFIXES {
            assert!(!s.is_empty(), "empty suffix");
            assert!(!s.contains('/'), "suffix {s:?} contains a path");
            assert!(!s.contains(' '), "suffix {s:?} contains a space");
            assert!(!s.contains('*'), "suffix {s:?} contains a wildcard");
            assert!(
                !s.starts_with('.'),
                "suffix {s:?} must not start with a dot"
            );
            assert_eq!(*s, s.to_ascii_lowercase(), "suffix {s:?} is not lowercase");
        }
    }

    #[test]
    fn path_shaped_trackers_still_block() {
        // These moved from the host table to the path table; keep the coverage.
        assert!(should_block_request(
            "https://www.pinterest.com/pin/create/button/?url=x"
        ));
        assert!(should_block_request(
            "https://www.linkedin.com/trk/click?ref=x"
        ));
    }

    #[test]
    fn no_scheme_and_odd_urls_do_not_panic() {
        for u in [
            "//cdn.example.com/x.js",
            "example.com/ad",
            "https://[::1]/x",
            "😀",
            "http://",
        ] {
            let _ = should_block_request(u);
        }
    }

    #[test]
    fn cosmetic_css_is_present_for_the_jni_fallback() {
        assert!(COSMETIC_CSS.contains("adsbygoogle"));
        assert!(COSMETIC_CSS.len() > 100);
    }
}
