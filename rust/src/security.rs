//! Safe-browsing heuristics: dangerous downloads, homograph / lookalike
//! domains, and private-network guards. Complements Chromium Safe Browsing
//! (which `WebView` provides) with fast local checks.

use crate::url_engine::{extract_host, is_local_or_private};

/// File extensions that should trigger a warning before download/open.
#[rustfmt::skip]
pub const DANGEROUS_EXTENSIONS: &[&str] = &[
    "apk", "exe", "msi", "bat", "cmd", "sh", "jar", "dmg", "pkg",
    "scr", "com", "pif", "vbs", "ps1", "hta", "iso", "img",
];

/// Returns the dangerous extension if the URL ends with one, else "".
#[must_use]
pub fn dangerous_extension(url: &str) -> String {
    let path = url.split('?').next().unwrap_or(url);
    let path = path.split('#').next().unwrap_or(path);
    let file = path.rsplit('/').next().unwrap_or(path);
    if let Some(dot) = file.rfind('.') {
        let ext = file[dot + 1..].to_ascii_lowercase();
        if DANGEROUS_EXTENSIONS.contains(&ext.as_str()) {
            return ext;
        }
    }
    String::new()
}

#[must_use]
pub fn is_dangerous_download(url: &str) -> bool {
    !dangerous_extension(url).is_empty()
}

/// Cyrillic/Greek lookalike spellings of well-known brands.
#[rustfmt::skip]
const LOOKALIKES: &[(&str, &str)] = &[
    ("g\u{043e}ogle", "google"),
    ("g\u{03bf}ogle", "google"),
    ("app\u{04bb}e", "apple"),
    ("micros\u{043e}ft", "microsoft"),
    ("paypa\u{04bb}", "paypal"),
    ("amaz\u{043e}n", "amazon"),
    ("faceb\u{043e}k", "facebook"),
];

/// Homograph / typosquat heuristics.
/// Returns a human-readable reason, or "" if the URL looks clean.
///
/// Loopback/private hosts are never flagged: `http://192.168.1.1` is the router
/// admin page, not a phishing site.
#[must_use]
pub fn suspicious_reason(url: &str) -> String {
    let host = extract_host(url);
    if host.is_empty() {
        return String::new();
    }
    let lower = host.to_ascii_lowercase();

    // Punycode (xn--) hosts are legitimate for IDN, but flag mixed-script lookalikes.
    if lower.contains("xn--") {
        // Mixed ASCII + punycode labels are a classic spoofing signal.
        let labels: Vec<&str> = lower.split('.').collect();
        let has_puny = labels.iter().any(|l| l.starts_with("xn--"));
        let has_ascii_brand = labels.iter().any(|l| {
            [
                "google",
                "apple",
                "microsoft",
                "paypal",
                "amazon",
                "facebook",
                "instagram",
            ]
            .contains(l)
        });
        if has_puny && has_ascii_brand {
            return "This domain mixes internationalized (punycode) labels with a well-known brand name — a common phishing trick.".into();
        }
    }

    // Cyrillic/Greek lookalike letters inside an otherwise ASCII brand host.
    for (spoof, real) in LOOKALIKES {
        if lower.contains(spoof) {
            return format!("This domain looks like '{real}' but uses lookalike characters. Verify the address carefully.");
        }
    }

    // IP-literal hosts are unusual — but LAN/loopback addresses are the normal
    // way to reach routers, NAS boxes and dev servers, so they stay unflagged.
    if lower.parse::<std::net::IpAddr>().is_ok() && !is_local_or_private(&lower) {
        return "This site is reached by IP address rather than a domain name.".into();
    }

    // Excessive subdomains can hide the real registrable domain.
    if lower.split('.').count() > 5 {
        return "This address has an unusually deep subdomain structure.".into();
    }

    String::new()
}

/// True if the URL uses cleartext http on a public host (not localhost/private).
#[must_use]
pub fn is_cleartext_public(url: &str) -> bool {
    if !url.to_ascii_lowercase().starts_with("http://") {
        return false;
    }
    let host = extract_host(url);
    !is_local_or_private(&host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_dangerous_downloads() {
        assert_eq!(dangerous_extension("https://x.com/app.apk?dl=1"), "apk");
        assert_eq!(dangerous_extension("https://x.com/setup.EXE"), "exe");
        assert_eq!(dangerous_extension("https://x.com/photo.jpg"), "");
        assert!(is_dangerous_download("https://x.com/a.sh"));
    }

    #[test]
    fn clean_urls_have_no_reason() {
        assert_eq!(suspicious_reason("https://www.google.com/search"), "");
        assert_eq!(suspicious_reason("https://github.com/ferris/browser"), "");
    }

    #[test]
    fn private_hosts_are_not_phishing() {
        // Regression: every IP-literal host used to be flagged, including the
        // router admin page the user is told to visit.
        assert_eq!(suspicious_reason("http://192.168.1.1/admin"), "");
        assert_eq!(suspicious_reason("http://127.0.0.1:8080/"), "");
        assert_eq!(suspicious_reason("http://localhost/"), "");
        // A public IP literal is still worth a nudge.
        assert!(!suspicious_reason("http://8.8.8.8/login").is_empty());
    }

    #[test]
    fn lookalike_and_deep_subdomain_flags() {
        assert!(suspicious_reason("https://xn--80ak6aa92e.com/").is_empty());
        assert!(!suspicious_reason("https://a.b.c.d.e.f.example.com/").is_empty());
    }

    #[test]
    fn non_ascii_urls_do_not_panic() {
        for u in [
            "https://münchen.de/x.apk",
            "https://例え.jp/😀.exe",
            "http://",
        ] {
            let _ = suspicious_reason(u);
            let _ = dangerous_extension(u);
            let _ = is_cleartext_public(u);
        }
    }

    #[test]
    fn cleartext_detection() {
        assert!(is_cleartext_public("http://example.com"));
        assert!(!is_cleartext_public("http://localhost:3000"));
        assert!(!is_cleartext_public("https://example.com"));
    }
}
