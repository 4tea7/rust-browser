//! Chrome Extensions Manifest V3 engine.
//!
//! Parses `manifest.json`, implements Chrome match patterns
//! (`*://*.example.com/*`, `<all_urls>`, …), and decides which content
//! scripts / styles to inject for a given page URL. The Android layer
//! (ExtensionEngine.kt) performs the actual `WebView` injection; all
//! policy decisions live here in Rust so they are unit-testable on host.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    #[serde(default)]
    pub manifest_version: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub host_permissions: Vec<String>,
    #[serde(default)]
    pub content_scripts: Vec<ContentScript>,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub background: Option<Background>,
    #[serde(default)]
    pub web_accessible_resources: Vec<WebAccessibleResource>,
    #[serde(default)]
    pub icons: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContentScript {
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub exclude_matches: Vec<String>,
    /// `include_globs` / `exclude_globs` narrow a match to certain URL shapes.
    #[serde(default)]
    pub include_globs: Vec<String>,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub js: Vec<String>,
    #[serde(default)]
    pub css: Vec<String>,
    #[serde(default)]
    pub run_at: Option<String>,
    #[serde(default)]
    pub all_frames: Option<bool>,
    /// `"ISOLATED"` (default) or `"MAIN"` — MAIN-world scripts need the page's
    /// own JS context; the host decides how to honour it.
    #[serde(default)]
    pub world: Option<String>,
    /// Inject into `about:blank` frames that the matching frame created.
    #[serde(default)]
    pub match_about_blank: Option<bool>,
    /// Also match when only the *origin* of a frame matches.
    #[serde(default)]
    pub match_origin_as_fallback: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Action {
    #[serde(default)]
    pub default_popup: Option<String>,
    #[serde(default)]
    pub default_title: Option<String>,
    #[serde(default)]
    pub default_icon: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Background {
    #[serde(default)]
    pub service_worker: Option<String>,
    #[serde(default)]
    pub scripts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebAccessibleResource {
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub matches: Vec<String>,
}

/// One injection decision for a page load.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Injection {
    pub extension_id: String,
    pub js_files: Vec<String>,
    pub css_files: Vec<String>,
    pub run_at: String,
    pub all_frames: bool,
    /// `"ISOLATED"` or `"MAIN"`.
    pub world: String,
}

pub fn parse_manifest(json: &str) -> Result<Manifest, String> {
    let m: Manifest =
        serde_json::from_str(json).map_err(|e| format!("invalid manifest.json: {e}"))?;
    if m.manifest_version != 3 {
        return Err(format!(
            "unsupported manifest_version {} (only MV3 is supported)",
            m.manifest_version
        ));
    }
    if m.name.trim().is_empty() {
        return Err("manifest.json is missing a non-empty \"name\"".into());
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// Chrome match patterns
// ---------------------------------------------------------------------------

struct ParsedUrl {
    scheme: String,
    host: String,
    path: String,
}

fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = host_port.rsplit('@').next().unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    Some(ParsedUrl {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        path: path.to_string(),
    })
}

fn scheme_matches(pattern_scheme: &str, url_scheme: &str) -> bool {
    pattern_scheme == "*" || pattern_scheme == url_scheme
}

fn host_matches(pattern_host: &str, url_host: &str) -> bool {
    let p = pattern_host.to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // *.example.com matches example.com and any subdomain (label aligned,
        // allocation free: `notexample.com` must not match `*.example.com`).
        return match url_host.len().checked_sub(suffix.len() + 1) {
            Some(cut) if url_host.len() > suffix.len() => {
                let bytes = url_host.as_bytes();
                bytes[cut] == b'.' && &bytes[cut + 1..] == suffix.as_bytes()
            }
            _ => url_host == suffix,
        };
    }
    p == url_host
}

fn path_matches(pattern_path: &str, url_path: &str) -> bool {
    // Chrome path patterns are globs where * matches any sequence.
    glob_match(pattern_path, url_path)
}

/// Glob matcher: `*` matches any (possibly empty) sequence; everything else literal.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // Iterative two-pointer glob match (linear-ish, no regex needed).
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Does a single Chrome match pattern match this URL?
/// Supports `<all_urls>`, `*://*/*`, `https://*.example.com/*`, `*://example.com/path*`.
#[must_use]
pub fn match_pattern(pattern: &str, url: &str) -> bool {
    let pat = pattern.trim();
    if pat == "<all_urls>" {
        return url.starts_with("http://") || url.starts_with("https://");
    }
    // Pattern form: scheme://host/path
    let Some((p_scheme, p_rest)) = pat.split_once("://") else {
        return false;
    };
    let (p_host, p_path) = match p_rest.find('/') {
        Some(i) => (&p_rest[..i], &p_rest[i..]),
        None => (p_rest, "/*"),
    };
    let Some(u) = parse_url(url) else {
        return false;
    };
    scheme_matches(p_scheme, &u.scheme)
        && host_matches(p_host, &u.host)
        && path_matches(p_path, &u.path)
}

fn content_script_matches(cs: &ContentScript, url: &str) -> bool {
    if cs.matches.is_empty() {
        return false;
    }
    if !cs.matches.iter().any(|p| match_pattern(p, url)) {
        return false;
    }
    if cs.exclude_matches.iter().any(|p| match_pattern(p, url)) {
        return false;
    }
    // Chrome applies include_globs after matches, and exclude_globs last.
    if !cs.include_globs.is_empty() && !cs.include_globs.iter().any(|g| glob_match(g, url)) {
        return false;
    }
    if cs.exclude_globs.iter().any(|g| glob_match(g, url)) {
        return false;
    }
    true
}

/// Parse `manifests_json` once per distinct payload.
///
/// `injections_for_url` is called on every navigation *and* every frame; before
/// this cache it re-ran `serde_json` over every installed manifest each time.
/// Parsed-and-cached extension manifests: `(id, manifest)` pairs.
type ManifestList = Vec<(String, Manifest)>;

fn parsed_manifests(manifests_json: &str) -> ManifestList {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Option<(String, ManifestList)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((key, parsed)) = guard.as_ref() {
            if key == manifests_json {
                return parsed.clone();
            }
        }
    }
    let parsed = parse_manifests(manifests_json);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((manifests_json.to_string(), parsed.clone()));
    }
    parsed
}

fn parse_manifests(manifests_json: &str) -> Vec<(String, Manifest)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(manifests_json) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let id = item
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let Some(manifest_value) = item.get("manifest") else {
            continue;
        };
        if let Ok(manifest) = serde_json::from_value::<Manifest>(manifest_value.clone()) {
            out.push((id, manifest));
        }
    }
    out
}

/// Decide injections for `url` across all installed extensions.
/// `manifests_json` is a JSON array of `{ "id": "...", "manifest": { ... } }`.
#[must_use]
pub fn injections_for_url(manifests_json: &str, url: &str) -> Vec<Injection> {
    let mut out = Vec::new();
    for (id, manifest) in parsed_manifests(manifests_json) {
        for cs in &manifest.content_scripts {
            if content_script_matches(cs, url) {
                let world = match cs.world.as_deref() {
                    Some(w) if w.eq_ignore_ascii_case("main") => "MAIN",
                    _ => "ISOLATED",
                };
                out.push(Injection {
                    extension_id: id.clone(),
                    js_files: cs.js.clone(),
                    css_files: cs.css.clone(),
                    run_at: cs.run_at.clone().unwrap_or_else(|| "document_idle".into()),
                    all_frames: cs.all_frames.unwrap_or(false),
                    world: world.to_string(),
                });
            }
        }
    }
    out
}

/// Validate that an extension may access `url` via `host_permissions` / permissions.
#[must_use]
pub fn extension_can_access(manifest_json: &str, url: &str) -> bool {
    let Ok(m) = parse_manifest(manifest_json) else {
        return false;
    };
    if m.host_permissions.iter().any(|p| match_pattern(p, url)) {
        return true;
    }
    // <all_urls> in host_permissions is handled by match_pattern.
    // Content-script matches also imply access for injection purposes.
    m.content_scripts
        .iter()
        .any(|cs| content_script_matches(cs, url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_patterns() {
        assert!(match_pattern("*://*/*", "https://example.com/a"));
        assert!(match_pattern(
            "https://*.example.com/*",
            "https://sub.example.com/x"
        ));
        assert!(match_pattern(
            "https://*.example.com/*",
            "https://example.com/x"
        ));
        assert!(!match_pattern(
            "https://*.example.com/*",
            "https://other.com/x"
        ));
        assert!(match_pattern("<all_urls>", "http://a.b/c"));
        assert!(!match_pattern("<all_urls>", "file:///etc/hosts"));
        assert!(match_pattern(
            "*://example.com/path*",
            "https://example.com/path/to/page"
        ));
        assert!(!match_pattern(
            "https://example.com/*",
            "http://example.com/x"
        ));
    }

    #[test]
    fn glob() {
        assert!(glob_match("/a/*/c", "/a/b/c"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("/a/b", "/a/c"));
    }

    #[test]
    fn parses_mv3_and_rejects_mv2() {
        let ok = r#"{"manifest_version":3,"name":"Demo","content_scripts":[{"matches":["https://*/*"],"js":["a.js"]}]}"#;
        let m = parse_manifest(ok).unwrap();
        assert_eq!(m.name, "Demo");
        assert_eq!(m.content_scripts[0].js, vec!["a.js"]);
        assert!(parse_manifest(r#"{"manifest_version":2,"name":"Old"}"#).is_err());
    }

    #[test]
    fn injection_decision() {
        let manifests = r#"[{"id":"ext1","manifest":{"manifest_version":3,"name":"Dark","content_scripts":[{"matches":["https://*/*"],"js":["dark.js"],"css":["dark.css"],"run_at":"document_start"}]}}]"#;
        let inj = injections_for_url(manifests, "https://example.com/page");
        assert_eq!(inj.len(), 1);
        assert_eq!(inj[0].js_files, vec!["dark.js"]);
        assert_eq!(inj[0].run_at, "document_start");
        assert!(injections_for_url(manifests, "file:///x").is_empty());
    }

    #[test]
    fn include_and_exclude_globs() {
        let manifests = r#"[{"id":"g","manifest":{"manifest_version":3,"name":"G","content_scripts":[
            {"matches":["https://*/*"],"js":["a.js"],"include_globs":["*://*/checkout*"]}]}}]"#;
        assert_eq!(
            injections_for_url(manifests, "https://shop.example/checkout/step1").len(),
            1
        );
        assert!(injections_for_url(manifests, "https://shop.example/cart").is_empty());

        let excluded = r#"[{"id":"g","manifest":{"manifest_version":3,"name":"G","content_scripts":[
            {"matches":["https://*/*"],"js":["a.js"],"exclude_globs":["*://*/private/*"]}]}}]"#;
        assert!(injections_for_url(excluded, "https://x.example/private/a").is_empty());
        assert_eq!(
            injections_for_url(excluded, "https://x.example/public/a").len(),
            1
        );
    }

    #[test]
    fn world_is_reported() {
        let manifests = r#"[{"id":"w","manifest":{"manifest_version":3,"name":"W","content_scripts":[
            {"matches":["https://*/*"],"js":["main.js"],"world":"MAIN"},
            {"matches":["https://*/*"],"js":["iso.js"]}]}}]"#;
        let inj = injections_for_url(manifests, "https://x.example/");
        assert_eq!(inj.len(), 2);
        assert_eq!(inj[0].world, "MAIN");
        assert_eq!(inj[1].world, "ISOLATED");
    }

    #[test]
    fn manifest_cache_returns_the_same_answer() {
        let manifests = r#"[{"id":"c","manifest":{"manifest_version":3,"name":"C","content_scripts":[
            {"matches":["https://*/*"],"js":["c.js"]}]}}]"#;
        let a = injections_for_url(manifests, "https://x.example/");
        let b = injections_for_url(manifests, "https://x.example/");
        assert_eq!(a, b);
        // A different payload must not hit the cache.
        let other = r#"[{"id":"d","manifest":{"manifest_version":3,"name":"D","content_scripts":[
            {"matches":["https://*/*"],"js":["d.js"]}]}}]"#;
        assert_eq!(
            injections_for_url(other, "https://x.example/")[0].js_files,
            vec!["d.js"]
        );
    }

    #[test]
    fn wildcard_host_matching_is_label_aligned() {
        assert!(!match_pattern(
            "https://*.example.com/*",
            "https://notexample.com/x"
        ));
        assert!(match_pattern(
            "https://*.example.com/*",
            "https://a.b.example.com/x"
        ));
        // Odd / malformed inputs must not panic.
        for (p, u) in [
            ("", ""),
            ("<all_urls>", ""),
            ("https://", "https://x"),
            ("*://*/*", "not a url"),
            ("https://*.example.com/*", "https://münchen.de/😀"),
        ] {
            let _ = match_pattern(p, u);
        }
    }

    #[test]
    fn host_permission_access() {
        let m =
            r#"{"manifest_version":3,"name":"X","host_permissions":["https://*.example.com/*"]}"#;
        assert!(extension_can_access(m, "https://a.example.com/"));
        assert!(!extension_can_access(m, "https://other.com/"));
    }
}
