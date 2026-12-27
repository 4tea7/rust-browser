//! Browser settings model (mirrored in `DataStore` on Android).

use serde::{Deserialize, Serialize};

/// Browser settings model.
///
/// Every field carries `#[serde(default)]`, so a settings blob written by an
/// older (or newer) build never resets the user's configuration wholesale —
/// only the fields it does not know about fall back. v2.7.0 parsed without
/// defaults, which meant adding one field wiped every setting on upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // a settings bag is booleans by nature
pub struct Settings {
    pub search_template: String,
    pub homepage: String,
    pub js_enabled: bool,
    pub desktop_ua: bool,
    pub blocker_enabled: bool,
    pub cosmetic_hiding: bool,
    pub https_first: bool,
    pub dark_mode: String, // "system" | "light" | "dark"
    pub accent_seed: String,
    pub clear_history_on_exit: bool,
    pub extension_injection: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            search_template: crate::url_engine::DEFAULT_SEARCH_TEMPLATE.into(),
            homepage: crate::url_engine::DEFAULT_HOMEPAGE.into(),
            js_enabled: true,
            desktop_ua: false,
            blocker_enabled: true,
            cosmetic_hiding: true,
            https_first: true,
            dark_mode: "system".into(),
            accent_seed: "ferris".into(),
            clear_history_on_exit: false,
            extension_injection: true,
        }
    }
}

impl Settings {
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }

    /// Parse a persisted settings blob, repairing invalid values.
    #[must_use]
    pub fn from_json(json: &str) -> Self {
        let mut s: Settings = serde_json::from_str(json).unwrap_or_default();
        s.repair();
        s
    }

    /// Clamp anything a user or an old build could have stored to a legal value.
    pub fn repair(&mut self) {
        if Self::validate_search_template(&self.search_template).is_err() {
            self.search_template = crate::url_engine::DEFAULT_SEARCH_TEMPLATE.into();
        }
        if !matches!(self.dark_mode.as_str(), "system" | "light" | "dark") {
            self.dark_mode = "system".into();
        }
        if self.homepage.trim().is_empty() {
            self.homepage = crate::url_engine::DEFAULT_HOMEPAGE.into();
        }
        if self.accent_seed.trim().is_empty() {
            self.accent_seed = "ferris".into();
        }
    }

    /// Validate a user-supplied search template (must contain %s and be https).
    pub fn validate_search_template(tpl: &str) -> Result<(), String> {
        let t = tpl.trim();
        if !t.contains("%s") {
            return Err("Search template must contain %s".into());
        }
        if !(t.starts_with("https://") || t.starts_with("http://")) {
            return Err("Search template must start with http:// or https://".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_roundtrip() {
        let s = Settings::default();
        assert!(s.js_enabled);
        assert_eq!(s.dark_mode, "system");
        let back = Settings::from_json(&s.to_json());
        assert_eq!(back.search_template, s.search_template);
        assert_eq!(Settings::from_json("not json").homepage, s.homepage);
    }

    #[test]
    fn missing_fields_fall_back_individually() {
        // A blob from an older build that only knows two fields must not wipe
        // the rest of the defaults — and must not fail wholesale.
        let partial = r#"{"js_enabled":false,"dark_mode":"dark"}"#;
        let s = Settings::from_json(partial);
        assert!(!s.js_enabled, "known field must survive");
        assert_eq!(s.dark_mode, "dark");
        assert!(
            s.blocker_enabled,
            "unknown-to-the-blob fields keep defaults"
        );
        assert_eq!(
            s.search_template,
            crate::url_engine::DEFAULT_SEARCH_TEMPLATE
        );
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let newer = r#"{"js_enabled":true,"some_future_field":42}"#;
        assert!(Settings::from_json(newer).js_enabled);
    }

    #[test]
    fn invalid_values_are_repaired() {
        let bad = r#"{"search_template":"ftp://x/%s","dark_mode":"psychedelic","homepage":"  "}"#;
        let s = Settings::from_json(bad);
        assert_eq!(
            s.search_template,
            crate::url_engine::DEFAULT_SEARCH_TEMPLATE
        );
        assert_eq!(s.dark_mode, "system");
        assert_eq!(s.homepage, crate::url_engine::DEFAULT_HOMEPAGE);
    }

    #[test]
    fn validates_template() {
        assert!(Settings::validate_search_template("https://x.com/?q=%s").is_ok());
        assert!(Settings::validate_search_template("https://x.com/").is_err());
        assert!(Settings::validate_search_template("ftp://x/%s").is_err());
    }
}
