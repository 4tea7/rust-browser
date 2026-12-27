//! URL normalization, omnibox resolution, HTTPS-First upgrade.
//! Pure, allocation-light logic shared by the Android UI via JNI.
//! No external URL crate — parsing is hand-rolled to keep the .so small
//! (important for the 800 MB workspace / APK size budget).
//!
//! Scheme policy (deliberate, security-relevant):
//! * `http:` / `https:` are the only navigable web schemes.
//! * `about:` and `file://` are passed through because the host needs them for
//!   internal pages and local file opens.
//! * `data:` is passed through (downloads rely on it) but is never produced by
//!   the omnibox for typed text.
//! * `javascript:` is *never* honoured — typed text becomes a search query.
//!   Running script from the address bar is a self-XSS vector; see the
//!   `javascript_scheme_is_never_executed` test.

#[rustfmt::skip]
pub const SEARCH_ENGINES: &[(&str, &str)] = &[
    ("DuckDuckGo", "https://duckduckgo.com/?q=%s"),
    ("Google", "https://www.google.com/search?q=%s"),
    ("Brave Search", "https://search.brave.com/search?q=%s"),
    ("Bing", "https://www.bing.com/search?q=%s"),
    ("Startpage", "https://www.startpage.com/sp/search?query=%s"),
    ("Ecosia", "https://www.ecosia.org/search?q=%s"),
    ("Mojeek", "https://www.mojeek.com/search?q=%s"),
];

pub const DEFAULT_SEARCH_TEMPLATE: &str = "https://duckduckgo.com/?q=%s";
pub const DEFAULT_HOMEPAGE: &str = "https://duckduckgo.com";

/// Second-level labels that behave like a public suffix for the purposes of
/// grouping ("the site") and allow-listing. Not a full Public Suffix List —
/// `docs/ARCHITECTURE.md` documents the trade-off and the upgrade path.
#[rustfmt::skip]
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "gov.cn", "com.tw", "com.hk",
    "com.sg", "com.my", "com.ph", "com.vn", "co.id", "co.th", "com.tr", "com.mx", "com.ar",
    "com.co", "com.pe", "com.ve", "com.uy", "com.ec", "com.bo", "com.py", "com.do", "com.gt",
    "com.sa", "com.eg", "com.pk", "com.ng", "com.ua", "com.pl", "co.za", "org.za", "co.il",
    "co.ke", "com.gh", "com.ma", "com.tn", "co.ir", "ac.ir", "gov.ir", "co.kr",
    // Common hosted-app suffixes: the *tenant* is the site, not the platform.
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
    "herokuapp.com", "web.app", "firebaseapp.com", "appspot.com", "blogspot.com",
    "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "r2.dev", "fly.dev",
];

/// Percent-encode a search query for a `%s` template (form encoding).
fn encode_query(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for b in q.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn build_search_url(query: &str, template: &str) -> String {
    let tpl = if template.contains("%s") {
        template
    } else {
        DEFAULT_SEARCH_TEMPLATE
    };
    tpl.replacen("%s", &encode_query(query), 1)
}

/// Heuristic "the user typed a location, not a query".
#[allow(clippy::case_sensitive_file_extension_comparisons)] // scheme prefixes, not file extensions
pub fn is_probably_url(input: &str) -> bool {
    let s = input.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://")
    {
        return true;
    }
    if lower.starts_with("about:") || lower.starts_with("file://") || lower.starts_with("data:") {
        return true;
    }
    if s.contains(' ') || s.contains('\t') {
        return false;
    }
    let host_part = s.split('/').next().unwrap_or(s);
    let host_part = host_part.split('?').next().unwrap_or(host_part);
    let host_part = host_part.split('#').next().unwrap_or(host_part);
    let host_only = host_part.split(':').next().unwrap_or(host_part);
    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if host_only.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some(dot) = host_only.rfind('.') {
        let tld = &host_only[dot + 1..];
        if tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
            return true;
        }
    }
    false
}

/// Resolve whatever the user typed into a navigable URL.
pub fn resolve_input(input: &str, search_template: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return DEFAULT_HOMEPAGE.to_string();
    }
    let lower = s.to_ascii_lowercase();
    // `javascript:` must never reach the WebView from the omnibox.
    if lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("blob:")
    {
        return build_search_url(s, search_template);
    }
    if lower.starts_with("about:") || lower.starts_with("data:") || lower.starts_with("file://") {
        return s.to_string();
    }
    if is_probably_url(s) {
        let with_scheme = if s.contains("://") {
            s.to_string()
        } else {
            // Bare hosts: HTTPS by default, but never for LAN/loopback addresses —
            // home routers and dev servers almost never answer on 443.
            let host = s.split('/').next().unwrap_or(s);
            let scheme = if is_local_or_private(host) {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{s}")
        };
        return upgrade_to_https(&with_scheme);
    }
    build_search_url(s, search_template)
}

pub fn upgrade_to_https(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("http://") {
        let host = extract_host(url);
        if !host.is_empty() && !is_local_or_private(&host) {
            // Preserve original case/path after the scheme.
            return format!("https://{}", &url[7..]);
        }
    }
    url.to_string()
}

#[allow(clippy::case_sensitive_file_extension_comparisons)] // TLD suffixes, not file extensions
pub fn is_local_or_private(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".internal")
        || h.ends_with(".localhost")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.octets()[0] == 0
                    // 100.64.0.0/10 carrier-grade NAT, common on mobile hotspots
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unique_local()
                    || v6.is_unspecified()
                    || v6.is_unicast_link_local()
            }
        };
    }
    false
}

pub fn extract_host(url: &str) -> String {
    let s = url.trim();
    let after_scheme = s.split("://").nth(1).unwrap_or(s);
    let host_port = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = host_port.split('?').next().unwrap_or(host_port);
    let host_port = host_port.split('#').next().unwrap_or(host_port);
    let host = host_port.rsplit('@').next().unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Host without its subdomains ("the site"), suffix-list aware.
pub fn extract_domain(url: &str) -> String {
    let host = extract_host(url);
    registrable_domain(&host)
}

/// Registrable domain of a bare host. `example.co.uk` → `example.co.uk`,
/// `a.b.example.co.uk` → `example.co.uk`, `localhost` → `localhost`.
pub fn registrable_domain(host: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        // Keep one label in front of the suffix.
        let start = labels.len().saturating_sub(3);
        return labels[start..].join(".");
    }
    last_two
}

/// Is `host` equal to, or a subdomain of, `domain`?
pub fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || host.len().checked_sub(domain.len()).is_some_and(|cut| {
            host.ends_with(domain) && host.as_bytes().get(cut - 1) == Some(&b'.')
        })
}

/// Favicon URL for a page: the site's own icon.
///
/// Deliberately *not* a third-party icon service — the previous implementation
/// asked `google.com/s2/favicons` for every visited host, which leaks the full
/// browsing set to Google and breaks offline/LAN pages.
pub fn favicon_url(url: &str) -> String {
    let host = extract_host(url);
    if host.is_empty() {
        return String::new();
    }
    format!("https://{host}/favicon.ico")
}

pub fn classify_input(input: &str) -> &'static str {
    let s = input.trim();
    if s.is_empty() {
        "empty"
    } else if is_probably_url(s) {
        "url"
    } else {
        "search"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_bare_domain_to_https() {
        assert_eq!(
            resolve_input("example.com", DEFAULT_SEARCH_TEMPLATE),
            "https://example.com"
        );
    }

    #[test]
    fn resolves_query_to_search() {
        let u = resolve_input("rust android browser", DEFAULT_SEARCH_TEMPLATE);
        assert!(
            u.starts_with("https://duckduckgo.com/?q=rust+android+browser"),
            "{u}"
        );
    }

    #[test]
    fn keeps_localhost_http() {
        assert_eq!(
            resolve_input("http://localhost:8080/x", DEFAULT_SEARCH_TEMPLATE),
            "http://localhost:8080/x"
        );
    }

    #[test]
    fn bare_private_addresses_stay_on_http() {
        // Regression: a router admin page has no :443 listener, so upgrading the
        // scheme guaranteed a failed load.
        assert_eq!(
            resolve_input("192.168.1.1/admin", DEFAULT_SEARCH_TEMPLATE),
            "http://192.168.1.1/admin"
        );
        assert_eq!(
            resolve_input("10.0.0.5", DEFAULT_SEARCH_TEMPLATE),
            "http://10.0.0.5"
        );
        assert_eq!(
            resolve_input("router.local", DEFAULT_SEARCH_TEMPLATE),
            "http://router.local"
        );
        assert_eq!(
            resolve_input("http://192.168.1.1/", DEFAULT_SEARCH_TEMPLATE),
            "http://192.168.1.1/"
        );
        // …while public hosts still get HTTPS-first.
        assert_eq!(
            resolve_input("1.1.1.1", DEFAULT_SEARCH_TEMPLATE),
            "https://1.1.1.1"
        );
    }

    #[test]
    fn upgrades_http_to_https() {
        assert_eq!(
            upgrade_to_https("http://example.com/a"),
            "https://example.com/a"
        );
        assert_eq!(
            upgrade_to_https("http://127.0.0.1:8000/a"),
            "http://127.0.0.1:8000/a"
        );
        assert_eq!(
            upgrade_to_https("https://example.com/a"),
            "https://example.com/a"
        );
    }

    #[test]
    fn detects_urls() {
        assert!(is_probably_url("github.com/ferris"));
        assert!(is_probably_url("https://example.com"));
        assert!(is_probably_url("HTTP://EXAMPLE.COM"));
        assert!(!is_probably_url("how to bake bread"));
        assert!(!is_probably_url("hello"));
        assert!(!is_probably_url("version 1.2"));
    }

    #[test]
    fn javascript_scheme_is_never_executed() {
        // Typed `javascript:` must become a search, not script execution.
        let out = resolve_input("javascript:alert(document.cookie)", DEFAULT_SEARCH_TEMPLATE);
        assert!(out.starts_with("https://duckduckgo.com/?q="), "{out}");
        assert!(!out.contains("javascript:"));
        let vb = resolve_input("vbscript:msgbox(1)", DEFAULT_SEARCH_TEMPLATE);
        assert!(vb.starts_with("https://duckduckgo.com/?q="));
    }

    #[test]
    fn custom_search_template() {
        assert_eq!(
            build_search_url("a b", "https://search.example/?q=%s&lang=en"),
            "https://search.example/?q=a+b&lang=en"
        );
        // A template without %s must fall back rather than produce a broken URL.
        assert_eq!(
            build_search_url("x", "https://search.example/"),
            DEFAULT_SEARCH_TEMPLATE.replacen("%s", "x", 1)
        );
    }

    #[test]
    fn favicon_and_host() {
        assert_eq!(
            extract_host("https://sub.example.com/p?q=1"),
            "sub.example.com"
        );
        assert_eq!(
            extract_host("https://sub.example.com./p"),
            "sub.example.com"
        );
        // Privacy: never route the host through a third-party icon service.
        let fav = favicon_url("https://example.com/a/b");
        assert_eq!(fav, "https://example.com/favicon.ico");
        assert!(!fav.contains("google.com"));
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(extract_domain("https://a.b.example.com/x"), "example.com");
        assert_eq!(
            extract_domain("https://www.example.co.uk/x"),
            "example.co.uk"
        );
        assert_eq!(extract_domain("https://news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(
            extract_domain("https://alice.github.io/repo"),
            "alice.github.io"
        );
        assert_eq!(extract_domain("http://localhost:3000"), "localhost");
        assert_eq!(extract_domain("https://example.com"), "example.com");
    }

    #[test]
    fn domain_suffix_match_is_label_aligned() {
        assert!(host_matches_domain("a.example.com", "example.com"));
        assert!(host_matches_domain("example.com", "example.com"));
        assert!(!host_matches_domain("notexample.com", "example.com"));
        assert!(!host_matches_domain("example.com.evil.net", "example.com"));
    }

    #[test]
    fn handles_non_ascii_without_panicking() {
        for input in [
            "https://münchen.de/straße",
            "https://例え.テスト",
            "https://x.com/😀",
            "http://",
        ] {
            let _ = resolve_input(input, DEFAULT_SEARCH_TEMPLATE);
            let _ = extract_host(input);
            let _ = extract_domain(input);
            let _ = favicon_url(input);
            let _ = is_probably_url(input);
            let _ = classify_input(input);
        }
    }
}
