//! Tab model + manager (pure logic; the Android UI mirrors this state).
//! Supports private tabs, pinning, mute, duplicate, recently-closed restore,
//! and hibernation flags for inactive tabs.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // tab flags mirror the UI toggles
pub struct Tab {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub favicon_url: String,
    pub is_private: bool,
    pub is_pinned: bool,
    pub is_muted: bool,
    pub is_hibernated: bool,
    pub is_loading: bool,
    pub progress: u8,
    pub last_accessed_ms: u64,
}

/// How many closed tabs stay restorable ("recently closed" in the UI).
pub const CLOSED_STACK_LIMIT: usize = 25;

impl Tab {
    #[must_use]
    pub fn new(id: u64, url: String, is_private: bool, now_ms: u64) -> Self {
        let favicon = crate::url_engine::favicon_url(&url);
        Self {
            id,
            url,
            title: String::new(),
            favicon_url: favicon,
            is_private,
            is_pinned: false,
            is_muted: false,
            is_hibernated: false,
            is_loading: false,
            progress: 0,
            last_accessed_ms: now_ms,
        }
    }
}

#[derive(Debug)]
pub struct TabManager {
    pub tabs: Vec<Tab>,
    pub active_id: Option<u64>,
    next_id: u64,
    closed_stack: Vec<Tab>,
}

impl Default for TabManager {
    /// Same state as [`TabManager::new`] — deriving `Default` used to leave
    /// `next_id` at 0, so the first tab got id 0 and could collide with a
    /// restored tab.
    fn default() -> Self {
        Self::new()
    }
}

impl TabManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tabs: Vec::new(),
            active_id: None,
            next_id: 1,
            closed_stack: Vec::new(),
        }
    }

    pub fn create(&mut self, url: String, is_private: bool, now_ms: u64) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab::new(id, url, is_private, now_ms));
        self.active_id = Some(id);
        id
    }

    pub fn get(&self, id: u64) -> Option<&Tab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn active(&self) -> Option<&Tab> {
        self.active_id.and_then(|id| self.get(id))
    }

    pub fn activate(&mut self, id: u64, now_ms: u64) -> bool {
        if self.get(id).is_none() {
            return false;
        }
        self.active_id = Some(id);
        if let Some(t) = self.get_mut(id) {
            t.last_accessed_ms = now_ms;
            t.is_hibernated = false;
        }
        true
    }

    /// Close a tab; returns the closed tab (pushed onto the restore stack).
    pub fn close(&mut self, id: u64) -> Option<Tab> {
        let pos = self.tabs.iter().position(|t| t.id == id)?;
        let tab = self.tabs.remove(pos);
        self.closed_stack.push(tab.clone());
        // (the clone is kept for the restore stack; the original is returned)
        if self.closed_stack.len() > CLOSED_STACK_LIMIT {
            self.closed_stack.remove(0);
        }
        if self.active_id == Some(id) {
            // Activate neighbour (prefer the tab that slid into this position).
            self.active_id = self
                .tabs
                .get(pos)
                .map(|t| t.id)
                .or_else(|| self.tabs.last().map(|t| t.id));
        }
        Some(tab)
    }

    pub fn duplicate(&mut self, id: u64, now_ms: u64) -> Option<u64> {
        let (url, is_private, title, is_pinned) = {
            let src = self.get(id)?;
            (
                src.url.clone(),
                src.is_private,
                src.title.clone(),
                src.is_pinned,
            )
        };
        let new_id = self.create(url, is_private, now_ms);
        if let Some(t) = self.get_mut(new_id) {
            t.title = title;
            t.is_pinned = is_pinned;
        }
        Some(new_id)
    }

    pub fn restore_closed(&mut self, now_ms: u64) -> Option<u64> {
        let mut tab = self.closed_stack.pop()?;
        tab.is_hibernated = false;
        tab.last_accessed_ms = now_ms;
        let id = tab.id;
        self.tabs.push(tab);
        self.active_id = Some(id);
        Some(id)
    }

    pub fn closed_count(&self) -> usize {
        self.closed_stack.len()
    }

    /// Hibernate tabs idle longer than `idle_ms` (frees `WebView` memory).
    pub fn hibernate_idle(&mut self, now_ms: u64, idle_ms: u64) {
        for t in &mut self.tabs {
            if Some(t.id) != self.active_id && now_ms.saturating_sub(t.last_accessed_ms) > idle_ms {
                t.is_hibernated = true;
            }
        }
    }

    pub fn count(&self) -> usize {
        self.tabs.len()
    }

    pub fn private_count(&self) -> usize {
        self.tabs.iter().filter(|t| t.is_private).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let mut m = TabManager::new();
        let a = m.create("https://a.com".into(), false, 1000);
        let b = m.create("https://b.com".into(), true, 2000);
        assert_eq!(m.count(), 2);
        assert_eq!(m.active_id, Some(b));
        assert_eq!(m.private_count(), 1);
        m.activate(a, 3000);
        assert_eq!(m.active_id, Some(a));
        let closed = m.close(a).unwrap();
        assert_eq!(closed.url, "https://a.com");
        assert_eq!(m.active_id, Some(b));
        assert_eq!(m.closed_count(), 1);
        let restored = m.restore_closed(4000).unwrap();
        assert_eq!(restored, a);
        assert_eq!(m.count(), 2);
    }

    #[test]
    fn default_matches_new() {
        let mut m = TabManager::default();
        let id = m.create("https://a.com".into(), false, 0);
        assert_eq!(id, 1, "first id must be 1, not 0");
    }

    #[test]
    fn closed_stack_is_bounded() {
        let mut m = TabManager::new();
        for i in 0..(CLOSED_STACK_LIMIT + 10) {
            let id = m.create(format!("https://{i}.example/"), false, i as u64);
            m.close(id);
        }
        assert_eq!(m.closed_count(), CLOSED_STACK_LIMIT);
        // Restoring brings back the most recently closed tab.
        assert!(m.restore_closed(1_000).is_some());
        assert_eq!(m.closed_count(), CLOSED_STACK_LIMIT - 1);
    }

    #[test]
    fn closing_the_last_tab_clears_the_active_id() {
        let mut m = TabManager::new();
        let a = m.create("https://a.com".into(), false, 0);
        assert!(m.close(a).is_some());
        assert_eq!(m.active_id, None);
        assert!(m.restore_closed(1).is_some());
        assert_eq!(m.count(), 1);
    }

    #[test]
    fn duplicate_and_hibernate() {
        let mut m = TabManager::new();
        let a = m.create("https://a.com".into(), false, 0);
        let b = m.create("https://b.com".into(), false, 0);
        m.activate(a, 0);
        m.hibernate_idle(10_000, 5_000);
        assert!(m.get(b).unwrap().is_hibernated);
        assert!(!m.get(a).unwrap().is_hibernated);
        let d = m.duplicate(a, 10_000).unwrap();
        assert_eq!(m.get(d).unwrap().url, "https://a.com");
    }
}
