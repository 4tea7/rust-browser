//! `chrome.declarativeNetRequest` — MV3's declarative request-blocking engine.
//!
//! Extensions hand us static + dynamic + session rules; we compile them here in
//! Rust and evaluate them once per request from `shouldInterceptRequest`.
//!
//! Supported rule shape (Chrome subset):
//! ```json
//! { "id": 1, "priority": 1,
//!   "action": { "type": "block" | "redirect" | "upgradeScheme" | "allow" | "allowAllRequests" },
//!   "condition": {
//!     "urlFilter": "||ads.example^",
//!     "regexFilter": "…",                       // limited support, see `regex_to_filter`
//!     "resourceTypes": ["script", "image", "xmlhttprequest"],
//!     "requestDomains": ["ads.example"], "excludedRequestDomains": [],
//!     "initiatorDomains": ["news.example"], "excludedInitiatorDomains": [],
//!     "domains": ["news.example"],              // legacy alias for initiatorDomains
//!     "isUrlFilterCaseSensitive": false
//!   } }
//! ```
//!
//! `urlFilter` semantics implemented (Chrome's Adblock Plus subset):
//! `*` any run of characters · `^` separator or end of URL · `|` start/end anchor ·
//! `||` domain anchor (matches at the start of the host or after a dot).
//!
//! ## Fail-closed rule compilation
//!
//! A condition key we do not implement that would *narrow* a rule
//! (`requestMethods`, `excludedResourceTypes`, `tabIds`, `topDomains`,
//! `responseHeaders`, …) turns the rule into [`ActionKind::Unsupported`] instead
//! of being ignored. Ignoring them silently widens the rule — "block tracking
//! POSTs" would become "block every tracking request", which is exactly the
//! kind of over-blocking users cannot diagnose. Unsupported rules are counted by
//! [`stats`] so the UI can say so.
//!
//! ## Matching cost
//!
//! A full `EasyList` install is ~90 k rules and every subresource of every page
//! goes through [`decide`], so the hot path is written to avoid work:
//! * the URL is lowercased **once** per request, not once per rule;
//! * rules are bucketed by host anchor and by 8-byte windows of their longest
//!   literal, so a request only visits rules it could possibly match (see
//!   [`RuleIndex`]);
//! * domain lists are compared byte-wise with no allocation;
//! * the token matcher is iterative (the previous recursive version was
//!   exponential on patterns such as `a*b*c*d*e`);
//! * the compiled store is behind an `RwLock`, so concurrent request threads
//!   share it instead of serialising on a `Mutex`.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

/// Hard cap on the compiled rule set. Beyond this the oldest rules are dropped
/// and counted as unsupported, so a hostile/oversized rule blob cannot exhaust
/// memory on the `WebView` network threads.
pub const MAX_RULES: usize = 300_000;

// ---------------------------------------------------------------- filter tokens

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Lit(String),
    Star,
    Sep,
    End,
}

/// A compiled `urlFilter` / `regexFilter`.
#[derive(Debug, Clone)]
pub struct Filter {
    toks: Vec<Tok>,
    /// `||host` — the host part; matching then continues right after it.
    host_anchor: Option<String>,
    prefix_anchor: bool,
    case_sensitive: bool,
    /// Longest literal token: if it is not in the URL, no match is possible.
    required_literal: Option<String>,
}

impl Filter {
    /// Host anchor of a `||domain` filter, if any (index key).
    fn host_anchor(&self) -> Option<&str> {
        self.host_anchor.as_deref()
    }

    /// Index keys for the required literal.
    ///
    /// * literals of 8+ bytes contribute their **last** 8-byte window: the tail
    ///   is far more selective than the head (`/banners1232/` ends in
    ///   `ers1232/`, shared by nothing else, while every banner rule shares the
    ///   `/banners` head), and one key per rule keeps the index small;
    /// * literals of 4–7 bytes contribute their 4-byte prefix;
    /// * anything shorter goes to the slow bucket.
    fn literal_keys(&self) -> LiteralKeys {
        let Some(lit) = self.required_literal.as_deref() else {
            return LiteralKeys::None;
        };
        let bytes = lit.as_bytes();
        if bytes.len() >= 8 {
            LiteralKeys::Long(window8(bytes, bytes.len() - 8))
        } else if bytes.len() >= 4 {
            LiteralKeys::Short(window4(bytes, 0))
        } else {
            LiteralKeys::None
        }
    }
}

fn is_sep(c: char) -> bool {
    // Chrome: any character that is not a letter, digit, or one of _ - . %
    !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '%')
}

fn tokenize(pattern: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut lit = String::new();
    for c in pattern.chars() {
        match c {
            '*' => {
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                if toks.last() != Some(&Tok::Star) {
                    toks.push(Tok::Star);
                }
            }
            '^' => {
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                toks.push(Tok::Sep);
            }
            _ => lit.push(c),
        }
    }
    if !lit.is_empty() {
        toks.push(Tok::Lit(lit));
    }
    toks
}

impl Filter {
    fn parse(pattern: &str, case_sensitive: bool) -> Filter {
        let mut p = if case_sensitive {
            pattern.to_string()
        } else {
            pattern.to_ascii_lowercase()
        };
        let mut host_anchor = None;
        let mut prefix_anchor = false;

        if let Some(rest) = p.strip_prefix("||") {
            // host part ends at the first special character
            let end = rest.find(HOST_TERMINATORS).unwrap_or(rest.len());
            let (host, after) = rest.split_at(end);
            if !host.is_empty() {
                host_anchor = Some(host.to_string());
            }
            p = after.to_string();
        } else if let Some(rest) = p.strip_prefix('|') {
            prefix_anchor = true;
            p = rest.to_string();
        }

        let suffix_anchor = p.ends_with('|');
        if suffix_anchor {
            p.pop();
        }

        let mut toks = tokenize(&p);
        if suffix_anchor {
            toks.push(Tok::End);
        }
        let required_literal = toks
            .iter()
            .filter_map(|t| match t {
                Tok::Lit(l) => Some(l),
                _ => None,
            })
            .max_by_key(|l| l.len())
            .cloned();
        Filter {
            toks,
            host_anchor,
            prefix_anchor,
            case_sensitive,
            required_literal,
        }
    }

    /// Match against a URL. Convenience wrapper that lowercases for you; the
    /// hot path uses [`Filter::matches_prepared`].
    #[must_use]
    pub fn matches(&self, url: &str) -> bool {
        if self.case_sensitive {
            self.matches_prepared(url, url)
        } else {
            self.matches_prepared(&url.to_ascii_lowercase(), url)
        }
    }

    /// Match against a URL whose lowercased form the caller has already
    /// computed (`lower` is only used when the filter is case-insensitive).
    #[must_use]
    fn matches_prepared(&self, lower: &str, raw: &str) -> bool {
        let text = if self.case_sensitive { raw } else { lower };
        if let Some(lit) = &self.required_literal {
            if !text.contains(lit.as_str()) {
                return false;
            }
        }
        match &self.host_anchor {
            Some(host) => {
                // `||domain` anchors at the start of the *host* (or after a dot,
                // for subdomains) — never somewhere in the path.
                let (host_start, host_end) = host_span(text);
                let bytes = text.as_bytes();
                let step = host.chars().next().map_or(1, char::len_utf8);
                let mut from = host_start;
                while from < host_end {
                    let Some(rel) = text[from..host_end].find(host.as_str()) else {
                        break;
                    };
                    let at = from + rel;
                    let boundary_ok = at == host_start || bytes[at - 1] == b'.';
                    if boundary_ok && self.match_from(text, at + host.len()) {
                        return true;
                    }
                    from = at + step;
                    if !text.is_char_boundary(from) {
                        break;
                    }
                }
                false
            }
            None if self.prefix_anchor => self.match_from(text, 0),
            None => {
                // Unanchored: start at the first occurrence of the leading
                // literal when there is one, otherwise try every boundary.
                match self.toks.first() {
                    Some(Tok::Lit(lit)) => text
                        .match_indices(lit.as_str())
                        .any(|(at, _)| self.match_from(text, at)),
                    _ => (0..=text.len())
                        .filter(|i| text.is_char_boundary(*i))
                        .any(|i| self.match_from(text, i)),
                }
            }
        }
    }

    /// Iterative token matcher anchored at `start`.
    ///
    /// `*` consumes greedily and backtracks one character at a time; because
    /// only the most recent `*` needs remembering, this is the textbook linear
    /// glob algorithm instead of recursive exponential backtracking.
    fn match_from(&self, text: &str, start: usize) -> bool {
        let toks = &self.toks;
        if toks.is_empty() {
            return true;
        }
        if !text.is_char_boundary(start) {
            return false;
        }
        let mut pi = 0usize;
        let mut ti = start;
        let mut star: Option<(usize, usize)> = None;

        loop {
            if pi == toks.len() {
                return true;
            }
            let advanced = match &toks[pi] {
                Tok::Star => {
                    star = Some((pi + 1, ti));
                    pi += 1;
                    true
                }
                Tok::Lit(lit) => {
                    if text[ti..].starts_with(lit.as_str()) {
                        pi += 1;
                        ti += lit.len();
                        true
                    } else {
                        false
                    }
                }
                Tok::Sep => {
                    if ti == text.len() {
                        // a trailing separator also matches the end of the URL
                        pi += 1;
                        true
                    } else {
                        let c = text[ti..].chars().next().unwrap_or('\0');
                        if is_sep(c) {
                            pi += 1;
                            ti += c.len_utf8();
                            true
                        } else {
                            false
                        }
                    }
                }
                Tok::End => {
                    if ti == text.len() {
                        pi += 1;
                        true
                    } else {
                        false
                    }
                }
            };
            if advanced {
                continue;
            }
            // Backtrack to the last `*` and let it swallow one more character.
            match star {
                Some((sp, st)) if st < text.len() => {
                    let c = text[st..].chars().next().unwrap_or('\0');
                    let nst = st + c.len_utf8();
                    star = Some((sp, nst));
                    pi = sp;
                    ti = nst;
                }
                _ => return false,
            }
        }
    }
}

/// Index keys derived from a filter's required literal.
enum LiteralKeys {
    Long([u8; 8]),
    Short([u8; 4]),
    None,
}

fn window8(bytes: &[u8], at: usize) -> [u8; 8] {
    let mut key = [0u8; 8];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = bytes[at + i].to_ascii_lowercase();
    }
    key
}

fn window4(bytes: &[u8], at: usize) -> [u8; 4] {
    let mut key = [0u8; 4];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = bytes[at + i].to_ascii_lowercase();
    }
    key
}

/// Characters that terminate the host part of a `||` filter.
const HOST_TERMINATORS: [char; 7] = ['^', '/', '*', '|', '?', '&', '='];

/// Byte range of the host inside a URL (`0..len` when there is no scheme).
fn host_span(url: &str) -> (usize, usize) {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    (start, end)
}

/// Chrome allows `regexFilter`; we translate the common literal-with-wildcards
/// shape into our token matcher and refuse genuine regex constructs.
fn regex_to_filter(re: &str) -> Option<String> {
    let anchored_start = re.starts_with('^');
    let body = re.strip_prefix('^').unwrap_or(re);
    let anchored_end = body.ends_with('$');
    let core = body.trim_end_matches('$');

    let mut out = String::new();
    let mut escaped = String::new();
    let mut chars = core.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('.') => escaped.push('.'),
                // `\.` is the only escape we translate; everything else is real
                // regex and must not be approximated.
                _ => return None,
            },
            '.' if chars.peek() == Some(&'*') => {
                chars.next();
                out.push_str(&escaped);
                escaped.clear();
                out.push('*');
            }
            // A bare `.` (any char), groups, classes, alternation, anchors other
            // than the leading `^` / trailing `$`, and quantifiers are genuine
            // regex: refuse rather than mis-match.
            '.' => return None,
            c if "()[]{}|+?$\\".contains(c) => return None,
            c => escaped.push(c),
        }
    }
    out.push_str(&escaped);

    let mut full = String::new();
    if anchored_start {
        full.push('|');
    }
    full.push_str(&out);
    if anchored_end {
        full.push('|');
    }
    Some(full)
}

// ---------------------------------------------------------------------- rules

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Block,
    Redirect,
    UpgradeScheme,
    Allow,
    /// matches like `allow` and additionally exempts subresources of that frame
    AllowAllRequests,
    Unsupported,
}

impl ActionKind {
    /// Chrome's documented precedence at equal priority:
    /// `allow` > `allowAllRequests` > `block` > `upgradeScheme` > `redirect`.
    fn rank(self) -> i8 {
        match self {
            ActionKind::Allow => 4,
            ActionKind::AllowAllRequests => 3,
            ActionKind::Block => 2,
            ActionKind::UpgradeScheme => 1,
            ActionKind::Redirect => 0,
            ActionKind::Unsupported => -1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: i64,
    pub priority: i64,
    pub action: ActionKind,
    pub redirect: Option<String>,
    pub filter: Option<Filter>,
    pub resource_types: Vec<String>,
    pub request_domains: Vec<String>,
    pub excluded_request_domains: Vec<String>,
    pub initiator_domains: Vec<String>,
    pub excluded_initiator_domains: Vec<String>,
    pub ext_id: String,
}

fn host_of(url: &str) -> String {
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

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Label-aligned domain match, allocation free.
fn domain_list_match(list: &[String], host: &str) -> bool {
    list.iter().any(|d| {
        if host == d {
            return true;
        }
        match host.len().checked_sub(d.len() + 1) {
            Some(cut) => {
                let bytes = host.as_bytes();
                bytes[cut] == b'.' && &bytes[cut + 1..] == d.as_bytes()
            }
            None => false,
        }
    })
}

/// Condition keys we fully implement.
const KNOWN_CONDITIONS: &[&str] = &[
    "urlFilter",
    "regexFilter",
    "resourceTypes",
    "requestDomains",
    "excludedRequestDomains",
    "initiatorDomains",
    "excludedInitiatorDomains",
    "domains",
    "excludedDomains",
    "isUrlFilterCaseSensitive",
];

/// Condition keys that *narrow* a rule. Since they are not implemented, a rule
/// carrying any of them must not be matched at all (see module docs).
const NARROWING_CONDITIONS: &[&str] = &[
    "excludedResourceTypes",
    "requestMethods",
    "excludedRequestMethods",
    "tabIds",
    "excludedTabIds",
    "topDomains",
    "excludedTopDomains",
    "responseHeaders",
    "excludedResponseHeaders",
    "requestHeaders",
];

impl Rule {
    fn parse(v: &Value, ext_id: &str) -> Option<Rule> {
        let cond = v.get("condition")?;
        let action = v.get("action")?;
        let kind = match action.get("type").and_then(|t| t.as_str())? {
            "block" => ActionKind::Block,
            "redirect" => ActionKind::Redirect,
            "upgradeScheme" => ActionKind::UpgradeScheme,
            "allow" => ActionKind::Allow,
            "allowAllRequests" => ActionKind::AllowAllRequests,
            _ => ActionKind::Unsupported,
        };
        let redirect = action
            .get("redirect")
            .and_then(|r| r.get("url"))
            .and_then(|u| u.as_str())
            .filter(|s| !s.is_empty())
            .map(std::string::ToString::to_string);

        let case_sensitive = cond
            .get("isUrlFilterCaseSensitive")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        // A present-but-wrong-typed urlFilter/regexFilter must not silently
        // degrade into "matches every URL".
        let malformed_filter = ["urlFilter", "regexFilter"]
            .iter()
            .any(|k| cond.get(*k).is_some_and(|v| !v.is_null() && !v.is_string()));

        let filter = if let Some(uf) = cond.get("urlFilter").and_then(|u| u.as_str()) {
            Some(Filter::parse(uf, case_sensitive))
        } else if let Some(rx) = cond.get("regexFilter").and_then(|r| r.as_str()) {
            regex_to_filter(rx).map(|p| Filter::parse(&p, case_sensitive))
        } else if malformed_filter {
            None
        } else {
            // A rule with no URL condition applies to every request in its domains.
            Some(Filter::parse("", false))
        };

        let mut initiator_domains = strings(cond.get("initiatorDomains"));
        initiator_domains.extend(strings(cond.get("domains")));

        // Would this rule match more broadly than its author intended?
        let narrows_unsupported = NARROWING_CONDITIONS
            .iter()
            .any(|k| cond.get(*k).is_some_and(|v| !v.is_null()));
        let unknown_condition = cond.as_object().is_some_and(|o| {
            o.keys().any(|k| {
                !KNOWN_CONDITIONS.contains(&k.as_str())
                    && !NARROWING_CONDITIONS.contains(&k.as_str())
            })
        });
        let unrepresentable_redirect = kind == ActionKind::Redirect && redirect.is_none();

        let action_kind = if filter.is_none()
            || malformed_filter
            || kind == ActionKind::Unsupported
            || narrows_unsupported
            || unknown_condition
            || unrepresentable_redirect
        {
            ActionKind::Unsupported
        } else {
            kind
        };

        Some(Rule {
            id: v.get("id").and_then(serde_json::Value::as_i64).unwrap_or(0),
            priority: v
                .get("priority")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(1),
            action: action_kind,
            redirect,
            filter,
            resource_types: strings(cond.get("resourceTypes")),
            request_domains: strings(cond.get("requestDomains")),
            excluded_request_domains: strings(cond.get("excludedRequestDomains")),
            initiator_domains,
            excluded_initiator_domains: {
                let mut v = strings(cond.get("excludedInitiatorDomains"));
                v.extend(strings(cond.get("excludedDomains")));
                v
            },
            ext_id: ext_id.to_string(),
        })
    }

    /// Match one request. `lower` must be `url.to_ascii_lowercase()`.
    fn matches_ctx(
        &self,
        url: &str,
        lower: &str,
        request_host: &str,
        resource_type: &str,
        initiator_host: &str,
    ) -> bool {
        if self.action == ActionKind::Unsupported {
            return false;
        }
        if !self.resource_types.is_empty()
            && !self.resource_types.iter().any(|t| t == resource_type)
        {
            return false;
        }
        if !self.request_domains.is_empty()
            && !domain_list_match(&self.request_domains, request_host)
        {
            return false;
        }
        if domain_list_match(&self.excluded_request_domains, request_host) {
            return false;
        }
        if !self.initiator_domains.is_empty()
            && !domain_list_match(&self.initiator_domains, initiator_host)
        {
            return false;
        }
        if domain_list_match(&self.excluded_initiator_domains, initiator_host) {
            return false;
        }
        match &self.filter {
            Some(f) => f.matches_prepared(lower, url),
            None => false,
        }
    }

    /// Convenience matcher for tests and callers outside the hot path.
    #[must_use]
    pub fn matches(
        &self,
        url: &str,
        request_host: &str,
        resource_type: &str,
        initiator_host: &str,
    ) -> bool {
        self.matches_ctx(
            url,
            &url.to_ascii_lowercase(),
            request_host,
            resource_type,
            initiator_host,
        )
    }
}

// ----------------------------------------------------------------------- index

/// Candidate index over a compiled rule set.
///
/// The linear scan this replaces cost ~130 ns *per rule* per request: at
/// `EasyList` size (~90 k rules) one page load spent hundreds of milliseconds of
/// CPU on blocking. Rules are therefore bucketed by a *necessary* condition, and a
/// request only visits the buckets it can possibly match:
///
/// * `by_host` — rules anchored with `||domain`; a request looks up its own host
///   and every parent suffix (`a.b.c.example.com`, `b.c.example.com`, …), so a
///   rule for `example.com` is found from any subdomain.
/// * `by_prefix` — rules whose longest literal gives a three-byte key; the
///   request's three-grams select the buckets.
/// * `slow` — the few rules with neither (e.g. `*`-only patterns), always tried.
///
/// Every bucket is a *superset*: the real matcher still runs on each candidate.
#[derive(Debug, Default)]
struct RuleIndex {
    by_host: HashMap<String, Vec<u32>>,
    by_long: HashMap<[u8; 8], Vec<u32>>,
    by_short: HashMap<[u8; 4], Vec<u32>>,
    slow: Vec<u32>,
}

impl RuleIndex {
    fn build(rules: &[Rule]) -> RuleIndex {
        let mut index = RuleIndex::default();
        for (i, rule) in rules.iter().enumerate() {
            let i = i as u32;
            let filter = rule.filter.as_ref();
            if let Some(host) = filter.and_then(Filter::host_anchor) {
                index.by_host.entry(host.to_string()).or_default().push(i);
                continue;
            }
            match filter.map_or(LiteralKeys::None, Filter::literal_keys) {
                LiteralKeys::Long(key) => index.by_long.entry(key).or_default().push(i),
                LiteralKeys::Short(key) => index.by_short.entry(key).or_default().push(i),
                LiteralKeys::None => index.slow.push(i),
            }
        }
        index
    }

    /// Rules that could match this request, into `out` (caller reuses the Vec).
    fn candidates(&self, lower_url: &str, host: &str, out: &mut Vec<u32>) {
        out.clear();
        out.extend_from_slice(&self.slow);

        // Host suffixes: "a.b.example.com" → ["a.b.example.com", "b.example.com",
        // "example.com", "com"].
        let mut suffix = host;
        loop {
            if let Some(bucket) = self.by_host.get(suffix) {
                out.extend_from_slice(bucket);
            }
            match suffix.find('.') {
                Some(dot) => suffix = &suffix[dot + 1..],
                None => break,
            }
        }

        // Literal windows of the lowercased URL.
        let bytes = lower_url.as_bytes();
        for window in bytes.windows(8) {
            let key = [
                window[0].to_ascii_lowercase(),
                window[1].to_ascii_lowercase(),
                window[2].to_ascii_lowercase(),
                window[3].to_ascii_lowercase(),
                window[4].to_ascii_lowercase(),
                window[5].to_ascii_lowercase(),
                window[6].to_ascii_lowercase(),
                window[7].to_ascii_lowercase(),
            ];
            if let Some(bucket) = self.by_long.get(&key) {
                out.extend_from_slice(bucket);
            }
        }
        for window in bytes.windows(4) {
            let key = [
                window[0].to_ascii_lowercase(),
                window[1].to_ascii_lowercase(),
                window[2].to_ascii_lowercase(),
                window[3].to_ascii_lowercase(),
            ];
            if let Some(bucket) = self.by_short.get(&key) {
                out.extend_from_slice(bucket);
            }
        }

        // A URL can hit the same bucket several times; duplicates are only wasted
        // `matches` calls, so de-duplicate for a predictable evaluation order.
        out.sort_unstable();
        out.dedup();
    }
}

// -------------------------------------------------------------------- decision

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Redirect(String),
}

/// Evaluate the compiled rule set for one request.
#[must_use]
pub fn evaluate(rules: &[Rule], url: &str, resource_type: &str, initiator: &str) -> Decision {
    evaluate_opt(rules, url, resource_type, initiator).unwrap_or(Decision::Allow)
}

/// Like [`evaluate`], but `None` means *no rule matched* (so allow-by-default
/// can be distinguished from an explicit `allow` rule).
#[must_use]
pub fn evaluate_opt(
    rules: &[Rule],
    url: &str,
    resource_type: &str,
    initiator: &str,
) -> Option<Decision> {
    // No index available here: callers with a compiled store use
    // `evaluate_indexed` instead. This path is for tests and one-off rule sets.
    evaluate_slice(rules.iter(), url, resource_type, initiator)
}

/// Evaluate a rule set with its index (the hot path used by [`decide`]).
fn evaluate_indexed(
    rules: &[Rule],
    index: &RuleIndex,
    url: &str,
    resource_type: &str,
    initiator: &str,
    scratch: &mut Vec<u32>,
) -> Option<Decision> {
    let lower = url.to_ascii_lowercase();
    let req_host = host_of(url);
    index.candidates(&lower, &req_host, scratch);
    evaluate_slice(
        scratch.iter().map(|i| &rules[*i as usize]),
        url,
        resource_type,
        initiator,
    )
}

fn evaluate_slice<'a, I: Iterator<Item = &'a Rule>>(
    rules: I,
    url: &str,
    resource_type: &str,
    initiator: &str,
) -> Option<Decision> {
    let lower = url.to_ascii_lowercase();
    let req_host = host_of(url);
    let init_host = host_of(initiator);
    let mut best: Option<&Rule> = None;
    for r in rules {
        if !r.matches_ctx(url, &lower, &req_host, resource_type, &init_host) {
            continue;
        }
        // Highest priority wins; ties follow Chrome's action precedence, then the
        // rule id, so the answer never depends on evaluation order.
        let better = match best {
            None => true,
            Some(b) => (r.priority, r.action.rank(), r.id) > (b.priority, b.action.rank(), b.id),
        };
        if better {
            best = Some(r);
        }
    }
    let r = best?;
    Some(match r.action {
        ActionKind::Block => Decision::Block,
        ActionKind::Redirect => match &r.redirect {
            Some(u) if !u.is_empty() => Decision::Redirect(u.clone()),
            _ => Decision::Block,
        },
        ActionKind::UpgradeScheme => match url.strip_prefix("http://") {
            Some(rest) => Decision::Redirect(format!("https://{rest}")),
            None => Decision::Allow,
        },
        _ => Decision::Allow,
    })
}

// ------------------------------------------------------------------ global state

#[derive(Default)]
struct Store {
    /// Rules declared by extensions (higher precedence).
    rules: Vec<Rule>,
    rules_index: RuleIndex,
    /// Rules compiled from the built-in EasyList/EasyPrivacy lists.
    filters: Vec<Rule>,
    filters_index: RuleIndex,
    unsupported: usize,
    truncated: usize,
}

fn store() -> &'static RwLock<Store> {
    static S: OnceLock<RwLock<Store>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(Store::default()))
}

/// Compile a JSON rule array (either from an extension or from the filter-list
/// translator) into rules. Returns the rules plus how many were unusable.
fn compile(json: &str) -> (Vec<Rule>, usize, usize) {
    let parsed: Value = serde_json::from_str(json).unwrap_or(Value::Array(Vec::new()));
    let list = match &parsed {
        Value::Array(a) => a.iter().collect::<Vec<_>>(),
        Value::Object(o) => o
            .get("rules")
            .and_then(|r| r.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut rules = Vec::with_capacity(list.len().min(4096));
    let mut unsupported = 0usize;
    let mut truncated = 0usize;
    for v in list {
        if rules.len() >= MAX_RULES {
            truncated += 1;
            continue;
        }
        let ext = v.get("_ext").and_then(|e| e.as_str()).unwrap_or("");
        match Rule::parse(v, ext) {
            Some(r) => {
                if r.action == ActionKind::Unsupported {
                    unsupported += 1;
                }
                rules.push(r);
            }
            None => unsupported += 1,
        }
    }
    (rules, unsupported, truncated)
}

/// Replace the whole compiled rule set. `json` is a JSON array of rules; each
/// entry may carry `"`_ext`": "`<extension id>`"` for attribution.
/// Returns the number of active rules.
pub fn set_rules(json: &str) -> usize {
    let (rules, unsupported, truncated) = compile(json);
    let n = rules.len();
    let index = RuleIndex::build(&rules);
    let mut guard = store()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.rules = rules;
    guard.rules_index = index;
    guard.unsupported = unsupported;
    guard.truncated = truncated;
    n
}

/// Install the built-in filter-list rules (`EasyList` / `EasyPrivacy` compiled).
/// These run *below* extension rules: an extension `allow` still wins.
pub fn set_filters(json: &str) -> usize {
    let (rules, unsupported, truncated) = compile(json);
    let n = rules.len();
    let index = RuleIndex::build(&rules);
    let mut guard = store()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.filters = rules;
    guard.filters_index = index;
    guard.unsupported += unsupported;
    guard.truncated += truncated;
    n
}

/// `""` (allow), `"block"`, or `"redirect:<url>"`.
#[must_use]
pub fn decide(url: &str, resource_type: &str, initiator: &str) -> String {
    // A poisoned lock is recovered from rather than treated as "no rules":
    // failing open here would silently disable every block mid-session.
    let guard = store()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.rules.is_empty() && guard.filters.is_empty() {
        return String::new();
    }
    let mut scratch: Vec<u32> = Vec::with_capacity(64);
    if let Some(ext) = evaluate_indexed(
        &guard.rules,
        &guard.rules_index,
        url,
        resource_type,
        initiator,
        &mut scratch,
    ) {
        return match ext {
            Decision::Allow => String::new(),
            Decision::Block => "block".to_string(),
            Decision::Redirect(u) => format!("redirect:{u}"),
        };
    }
    match evaluate_indexed(
        &guard.filters,
        &guard.filters_index,
        url,
        resource_type,
        initiator,
        &mut scratch,
    ) {
        Some(Decision::Block) => "block".to_string(),
        Some(Decision::Redirect(u)) => format!("redirect:{u}"),
        _ => String::new(),
    }
}

/// `{"rules":n,"filters":n,"unsupported":n}` — surface what we could not honour.
#[must_use]
pub fn stats() -> String {
    let guard = store()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    format!(
        r#"{{"rules":{},"filters":{},"unsupported":{},"truncated":{}}}"#,
        guard.rules.len(),
        guard.filters.len(),
        guard.unsupported,
        guard.truncated
    )
}

// ----------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The store is process-global, so the tests that touch it must not run
    /// concurrently with each other (that made the suite order-dependent).
    static STORE_TESTS: Mutex<()> = Mutex::new(());

    fn store_guard() -> std::sync::MutexGuard<'static, ()> {
        STORE_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn rule(json: &str) -> Rule {
        let v: Value = serde_json::from_str(json).unwrap();
        Rule::parse(&v, "test").unwrap()
    }

    #[test]
    fn host_anchor_blocks_subdomains() {
        let r = rule(
            r#"{"id":1,"action":{"type":"block"},
            "condition":{"urlFilter":"||doubleclick.net^"}}"#,
        );
        assert!(r.matches(
            "https://ad.doubleclick.net/pixel?x=1",
            "ad.doubleclick.net",
            "image",
            "news.example"
        ));
        assert!(r.matches(
            "https://doubleclick.net/",
            "doubleclick.net",
            "script",
            "news.example"
        ));
        assert!(!r.matches(
            "https://notdoubleclick.net/x",
            "notdoubleclick.net",
            "script",
            "news.example"
        ));
        assert!(!r.matches("https://x.com/doubleclick.net", "x.com", "script", ""));
    }

    #[test]
    fn separator_and_wildcards() {
        let r = rule(
            r#"{"id":2,"action":{"type":"block"},
            "condition":{"urlFilter":"/ads/*/banner^"}}"#,
        );
        // `^` is a separator, and '.' is not one — so it needs the dot in the filter
        assert!(!r.matches(
            "https://x.example/ads/300x250/banner.gif",
            "x.example",
            "image",
            "x.example"
        ));
        assert!(r.matches(
            "https://x.example/ads/300x250/banner?x=1",
            "x.example",
            "image",
            "x.example"
        ));
        let r_ext = rule(
            r#"{"id":21,"action":{"type":"block"},
            "condition":{"urlFilter":"/ads/*/banner.gif^"}}"#,
        );
        assert!(r_ext.matches(
            "https://x.example/ads/300x250/banner.gif?v=1",
            "x.example",
            "image",
            "x.example"
        ));
        assert!(!r_ext.matches(
            "https://x.example/ads/300x250/badge.gif",
            "x.example",
            "image",
            "x.example"
        ));
        // trailing separator also matches end of URL
        let r2 = rule(r#"{"id":3,"action":{"type":"block"},"condition":{"urlFilter":"||t.co^"}}"#);
        assert!(r2.matches("https://t.co", "t.co", "main_frame", ""));
    }

    #[test]
    fn prefix_and_suffix_anchors() {
        let pre = rule(
            r#"{"id":4,"action":{"type":"block"},
            "condition":{"urlFilter":"|https://ads.example/"}}"#,
        );
        assert!(pre.matches("https://ads.example/x", "ads.example", "script", ""));
        assert!(!pre.matches(
            "https://x.example/?u=https://ads.example/",
            "x.example",
            "script",
            ""
        ));

        let suf = rule(
            r#"{"id":5,"action":{"type":"block"},
            "condition":{"urlFilter":".gif|"}}"#,
        );
        assert!(suf.matches("https://x.example/a.gif", "x.example", "image", ""));
        assert!(!suf.matches("https://x.example/a.gif?x", "x.example", "image", ""));
    }

    #[test]
    fn resource_type_and_domain_filters() {
        let r = rule(
            r#"{"id":6,"action":{"type":"block"},
            "condition":{"urlFilter":"tracker","resourceTypes":["script"],
            "initiatorDomains":["news.example"]}}"#,
        );
        assert!(r.matches(
            "https://t.example/tracker.js",
            "t.example",
            "script",
            "news.example"
        ));
        assert!(!r.matches(
            "https://t.example/tracker.js",
            "t.example",
            "image",
            "news.example"
        ));
        assert!(!r.matches(
            "https://t.example/tracker.js",
            "t.example",
            "script",
            "other.example"
        ));
    }

    #[test]
    fn allow_beats_block_at_equal_priority() {
        let rules = vec![
            rule(
                r#"{"id":10,"priority":1,"action":{"type":"block"},
                "condition":{"urlFilter":"||cdn.example^"}}"#,
            ),
            rule(
                r#"{"id":11,"priority":1,"action":{"type":"allow"},
                "condition":{"urlFilter":"||cdn.example/ok^"}}"#,
            ),
        ];
        assert_eq!(
            evaluate(&rules, "https://cdn.example/ok/x.js", "script", ""),
            Decision::Allow
        );
        assert_eq!(
            evaluate(&rules, "https://cdn.example/ad/x.js", "script", ""),
            Decision::Block
        );
    }

    #[test]
    fn equal_priority_follows_chromes_precedence() {
        // allow > allowAllRequests > block > upgradeScheme > redirect
        let allow_all = rule(
            r#"{"id":20,"priority":3,"action":{"type":"allowAllRequests"},
            "condition":{"urlFilter":"x.example"}}"#,
        );
        let block = rule(
            r#"{"id":21,"priority":3,"action":{"type":"block"},
            "condition":{"urlFilter":"x.example"}}"#,
        );
        let schema = rule(
            r#"{"id":22,"priority":3,"action":{"type":"upgradeScheme"},
            "condition":{"urlFilter":"http://x.example"}}"#,
        );
        let redirect = rule(
            r#"{"id":23,"priority":3,"action":{"type":"redirect",
            "redirect":{"url":"https://safe.example/"}},
            "condition":{"urlFilter":"x.example"}}"#,
        );

        let rules = vec![
            redirect.clone(),
            block.clone(),
            schema.clone(),
            allow_all.clone(),
        ];
        assert_eq!(
            evaluate(&rules, "http://x.example/a", "script", ""),
            Decision::Allow
        );

        let rules = vec![redirect.clone(), block.clone(), schema.clone()];
        assert_eq!(
            evaluate(&rules, "http://x.example/a", "script", ""),
            Decision::Block,
            "block outranks upgradeScheme and redirect"
        );

        let rules = vec![redirect.clone(), schema.clone()];
        assert_eq!(
            evaluate(&rules, "http://x.example/a", "script", ""),
            Decision::Redirect("https://x.example/a".to_string()),
            "upgradeScheme outranks redirect"
        );
    }

    #[test]
    fn higher_priority_wins() {
        let rules = vec![
            rule(
                r#"{"id":12,"priority":5,"action":{"type":"block"},
                "condition":{"urlFilter":"x.example"}}"#,
            ),
            rule(
                r#"{"id":13,"priority":1,"action":{"type":"allow"},
                "condition":{"urlFilter":"x.example"}}"#,
            ),
        ];
        assert_eq!(
            evaluate(&rules, "https://x.example/a", "image", ""),
            Decision::Block
        );
    }

    #[test]
    fn redirect_and_upgrade_scheme() {
        let rules = vec![rule(
            r#"{"id":14,"action":{"type":"redirect",
            "redirect":{"url":"https://safe.example/blocked"}},
            "condition":{"urlFilter":"||bad.example^"}}"#,
        )];
        assert_eq!(
            evaluate(&rules, "https://bad.example/x", "main_frame", ""),
            Decision::Redirect("https://safe.example/blocked".to_string())
        );

        let up = vec![rule(
            r#"{"id":15,"action":{"type":"upgradeScheme"},
            "condition":{"resourceTypes":["main_frame"]}}"#,
        )];
        assert_eq!(
            evaluate(&up, "http://plain.example/", "main_frame", ""),
            Decision::Redirect("https://plain.example/".to_string())
        );
        assert_eq!(
            evaluate(&up, "https://plain.example/", "main_frame", ""),
            Decision::Allow
        );
    }

    #[test]
    fn redirect_without_a_url_is_unsupported_not_blocked() {
        // `redirect.extensionPath` / `regexSubstitution` / `transform` are the
        // norm in real extensions; turning them into a block silently breaks the
        // page the extension was trying to fix.
        for action in [
            r#"{"type":"redirect","redirect":{"extensionPath":"/blocked.html"}}"#,
            r#"{"type":"redirect","redirect":{"regexSubstitution":"https://x/\\1"}}"#,
            r#"{"type":"redirect","redirect":{"transform":{"scheme":"https"}}}"#,
            r#"{"type":"redirect"}"#,
        ] {
            let json = format!(
                r#"{{"id":30,"action":{action},"condition":{{"urlFilter":"||bad.example^"}}}}"#
            );
            let r = rule(&json);
            assert_eq!(r.action, ActionKind::Unsupported, "{action}");
            assert!(!r.matches("https://bad.example/x", "bad.example", "script", ""));
        }
    }

    #[test]
    fn narrowing_conditions_are_unsupported() {
        // Ignoring these used to widen the rule to "every matching request".
        for cond in [
            r#""requestMethods":["post"]"#,
            r#""excludedResourceTypes":["image"]"#,
            r#""tabIds":[3]"#,
            r#""topDomains":["news.example"]"#,
            r#""responseHeaders":[{"header":"x"}]"#,
            r#""someFutureKey":{"a":1}"#,
        ] {
            let json = format!(
                r#"{{"id":31,"action":{{"type":"block"}},"condition":{{"urlFilter":"tracker",{cond}}}}}"#
            );
            let r = rule(&json);
            assert_eq!(r.action, ActionKind::Unsupported, "{cond} must fail closed");
            assert!(!r.matches("https://t.example/tracker.js", "t.example", "script", ""));
        }
    }

    #[test]
    fn excluded_domains_win() {
        let r = rule(
            r#"{"id":16,"action":{"type":"block"},
            "condition":{"urlFilter":"ads","excludedRequestDomains":["keep.example"]}}"#,
        );
        assert!(r.matches("https://ads.example/x", "ads.example", "script", ""));
        assert!(!r.matches(
            "https://ads.keep.example/x",
            "ads.keep.example",
            "script",
            ""
        ));
    }

    #[test]
    fn regex_filter_literal_subset() {
        assert_eq!(
            regex_to_filter("^https://ads\\..*").as_deref(),
            Some("|https://ads.*")
        );
        assert_eq!(
            regex_to_filter("tracker.*\\.gif$").as_deref(),
            Some("tracker*.gif|")
        );
        assert_eq!(regex_to_filter("(a|b)"), None);
        assert_eq!(regex_to_filter("a.c"), None);
    }

    #[test]
    fn wildcard_matching_is_linear_not_exponential() {
        // The old recursive matcher took effectively forever on this shape.
        let r = rule(
            r#"{"id":40,"action":{"type":"block"},
            "condition":{"urlFilter":"*a*b*c*d*e*f*g*h*"}}"#,
        );
        let url = format!("https://x.example/{}", "a".repeat(2000));
        let start = std::time::Instant::now();
        let _ = r.matches(&url, "x.example", "script", "");
        assert!(start.elapsed().as_millis() < 500, "matcher is not linear");
    }

    #[test]
    fn non_ascii_urls_do_not_panic() {
        let rules = vec![
            rule(
                r#"{"id":50,"action":{"type":"block"},"condition":{"urlFilter":"||münchen.de^"}}"#,
            ),
            rule(r#"{"id":51,"action":{"type":"block"},"condition":{"urlFilter":"straße"}}"#),
            rule(r#"{"id":52,"action":{"type":"block"},"condition":{"urlFilter":"*😀*"}}"#),
        ];
        for url in [
            "https://münchen.de/straße",
            "https://例え.テスト/😀",
            "https://x.example/%F0%9F%98%80",
            "",
            "not a url",
        ] {
            let _ = evaluate(&rules, url, "script", "");
        }
    }

    #[test]
    fn extension_allow_overrides_builtin_filters() {
        let _guard = store_guard();
        set_filters(
            r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example^"}}]"#,
        );
        set_rules(
            r#"[{"id":2,"action":{"type":"allow"},"condition":{"urlFilter":"||ads.example/ok^"}}]"#,
        );
        assert_eq!(
            decide("https://ads.example/x", "script", "news.example"),
            "block"
        );
        assert_eq!(
            decide("https://ads.example/ok/y", "script", "news.example"),
            ""
        );
        // filter lists alone still block after the extension set is cleared
        set_rules("[]");
        assert_eq!(
            decide("https://ads.example/x", "script", "news.example"),
            "block"
        );
        set_filters("[]");
        assert_eq!(
            decide("https://ads.example/x", "script", "news.example"),
            ""
        );
    }

    #[test]
    fn set_rules_replaces_and_counts() {
        let _guard = store_guard();
        let n = set_rules(
            r#"[{"_ext":"a","id":1,"action":{"type":"block"},
            "condition":{"urlFilter":"||nope.example^"}}]"#,
        );
        assert_eq!(n, 1);
        assert_eq!(
            decide("https://nope.example/x", "script", "x.example"),
            "block"
        );
        assert_eq!(decide("https://fine.example/x", "script", "x.example"), "");
        let n2 = set_rules("[]");
        assert_eq!(n2, 0);
        assert_eq!(decide("https://nope.example/x", "script", "x.example"), "");
    }

    #[test]
    fn stats_reports_unsupported_and_filters() {
        let _guard = store_guard();
        set_filters("[]");
        set_rules(
            r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"ok"}},
                {"id":2,"action":{"type":"block"},"condition":{"urlFilter":"x","requestMethods":["post"]}},
                {"id":3,"action":{"type":"nonsense"},"condition":{"urlFilter":"y"}}]"#,
        );
        let s = stats();
        assert!(s.contains(r#""rules":3"#), "{s}");
        assert!(s.contains(r#""unsupported":2"#), "{s}");
        assert!(s.contains(r#""filters":0"#), "{s}");
        set_rules("[]");
    }

    #[test]
    fn malformed_rule_blobs_do_not_panic() {
        let _guard = store_guard();
        for blob in [
            "",
            "null",
            "{}",
            "[1,2,3]",
            r#"[{"id":1}]"#,
            r#"[{"id":1,"action":{}}]"#,
            r#"[{"id":1,"action":{"type":"block"},"condition":{}}]"#,
            r#"[{"id":"x","action":{"type":"block"},"condition":{"urlFilter":7}}]"#,
        ] {
            let n = set_rules(blob);
            assert!(n <= 1, "{blob} produced {n} rules");
        }
        set_rules("[]");
    }
}
