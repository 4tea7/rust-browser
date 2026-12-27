//! History + bookmark domain logic (persistence is Room/SQLite on Android;
//! this module holds the ranking/search rules so they are testable in Rust).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub visit_count: u32,
    pub last_visit_ms: u64,
    pub is_private: bool,
}

/// Upper bound on retained visits. Without a cap the store grows for the
/// lifetime of the install (the UI can only ever show a few hundred rows).
pub const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Default)]
pub struct HistoryStore {
    entries: Vec<HistoryEntry>,
}

impl HistoryStore {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Record a visit. Private visits are never stored.
    pub fn record(&mut self, url: &str, title: &str, now_ms: u64, is_private: bool) {
        if is_private || url.starts_with("about:") || url.starts_with("data:") || url.is_empty() {
            return;
        }
        if let Some(e) = self.entries.iter_mut().find(|e| e.url == url) {
            e.visit_count += 1;
            e.last_visit_ms = now_ms;
            if !title.is_empty() {
                e.title = title.to_string();
            }
        } else {
            self.entries.push(HistoryEntry {
                url: url.to_string(),
                title: title.to_string(),
                visit_count: 1,
                last_visit_ms: now_ms,
                is_private: false,
            });
            if self.entries.len() > MAX_ENTRIES {
                // Drop the coldest entry, not the oldest — a page the user still
                // visits daily should outlive a one-off from last year.
                if let Some(idx) = self
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| (e.visit_count, e.last_visit_ms))
                    .map(|(i, _)| i)
                {
                    self.entries.remove(idx);
                }
            }
        }
    }

    /// Omnibox suggestions.
    ///
    /// Ranking: a host/prefix hit beats a substring hit, then visit count, then
    /// recency. Lowercasing is allocated once per entry and discarded, instead
    /// of per comparison, and the empty-query path does not clone the store.
    #[must_use]
    pub fn suggest(&self, query: &str, limit: usize) -> Vec<HistoryEntry> {
        let q = query.trim().to_ascii_lowercase();
        if limit == 0 {
            return Vec::new();
        }
        if q.is_empty() {
            let mut refs: Vec<&HistoryEntry> = self.entries.iter().collect();
            refs.sort_by(|a, b| b.last_visit_ms.cmp(&a.last_visit_ms));
            refs.truncate(limit);
            return refs.into_iter().cloned().collect();
        }
        let mut hits: Vec<(u8, &HistoryEntry)> = Vec::new();
        for e in &self.entries {
            let url = e.url.to_ascii_lowercase();
            let title = e.title.to_ascii_lowercase();
            // 0 = host starts with the query, 1 = contains it, np = no hit.
            let tier = if crate::url_engine::extract_host(&url).starts_with(&q) {
                0
            } else if url.starts_with(&q) {
                1
            } else if url.contains(&q) || title.contains(&q) {
                2
            } else {
                continue;
            };
            hits.push((tier, e));
        }
        hits.sort_by(|(ta, a), (tb, b)| {
            ta.cmp(tb)
                .then(b.visit_count.cmp(&a.visit_count))
                .then(b.last_visit_ms.cmp(&a.last_visit_ms))
                .then_with(|| a.url.cmp(&b.url))
        });
        hits.into_iter()
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect()
    }

    pub fn remove(&mut self, url: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.url != url);
        self.entries.len() != before
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Remove entries older than `cutoff_ms`.
    pub fn prune_older_than(&mut self, cutoff_ms: u64) {
        self.entries.retain(|e| e.last_visit_ms >= cutoff_ms);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub folder: String,
    pub created_ms: u64,
}

/// Export bookmarks as a Netscape HTML file (importable by Chrome/Firefox).
#[must_use]
pub fn bookmarks_to_html(bookmarks: &[Bookmark]) -> String {
    let mut html = String::from(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<!-- This is an automatically generated file. -->\n\
         <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
         <TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n",
    );
    for b in bookmarks {
        // Escape both sides: a bookmark URL containing a quote used to break the
        // export file (and inject markup into it).
        html.push_str(&format!(
            "    <DT><A HREF=\"{}\" ADD_DATE=\"{}\">{}</A>\n",
            escape_html(&b.url),
            b.created_ms / 1000,
            escape_html(&b.title)
        ));
    }
    html.push_str("</DL><p>\n");
    html
}

/// Minimal HTML-attribute/text escaping (`&` first, then the delimiters).
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_suggests() {
        let mut h = HistoryStore::new();
        h.record("https://rust-lang.org", "Rust", 100, false);
        h.record("https://rust-lang.org", "Rust", 200, false);
        h.record("https://example.com", "Example", 300, false);
        h.record("https://secret.com", "Secret", 400, true); // private: ignored
        assert_eq!(h.len(), 2);
        let s = h.suggest("rust", 5);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].visit_count, 2);
        assert_eq!(h.suggest("", 5).len(), 2);
    }

    #[test]
    fn prune_and_remove() {
        let mut h = HistoryStore::new();
        h.record("https://a.com", "A", 100, false);
        h.record("https://b.com", "B", 900, false);
        h.prune_older_than(500);
        assert_eq!(h.len(), 1);
        assert!(h.remove("https://b.com"));
        assert!(h.is_empty());
    }

    #[test]
    fn html_export() {
        let b = vec![Bookmark {
            id: 1,
            url: "https://x.com".into(),
            title: "X & Y".into(),
            folder: String::new(),
            created_ms: 1_700_000_000_000,
        }];
        let html = bookmarks_to_html(&b);
        assert!(html.contains("HREF=\"https://x.com\""));
        assert!(html.contains("X &amp; Y"));
    }

    #[test]
    fn html_export_escapes_quotes_and_angle_brackets() {
        let b = vec![Bookmark {
            id: 1,
            url: "https://x.com/?q=\"onmouseover=\"alert(1)".into(),
            title: "<b>bold</b>".into(),
            folder: String::new(),
            created_ms: 0,
        }];
        let html = bookmarks_to_html(&b);
        assert!(!html.contains("\"onmouseover=\""));
        assert!(html.contains("&quot;onmouseover=&quot;"));
        assert!(html.contains("&lt;b&gt;bold&lt;/b&gt;"));
    }

    #[test]
    fn ranking_prefers_host_prefix_then_visits() {
        let mut h = HistoryStore::new();
        h.record("https://example.com/rust", "Page", 100, false);
        h.record(
            "https://blog.example.org/rust-news",
            "Rust news",
            200,
            false,
        );
        for t in 0..3 {
            h.record("https://example.com/rust", "Page", 300 + t, false);
        }
        let s = h.suggest("rust", 5);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].url, "https://example.com/rust", "highest ranked first");
        assert!(h.suggest("rust", 0).is_empty());
    }

    #[test]
    fn entry_count_is_capped() {
        let mut h = HistoryStore::new();
        for i in 0..(MAX_ENTRIES + 25) {
            h.record(&format!("https://e{i}.example/"), "t", i as u64, false);
        }
        assert_eq!(h.len(), MAX_ENTRIES);
    }
}
