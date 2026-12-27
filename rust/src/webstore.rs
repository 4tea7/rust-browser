//! Chrome Web Store link handling.
//!
//! Chrome installs Web Store extensions from an "update check" endpoint that
//! answers with a signed CRX3 archive:
//!
//! ```text
//! https://clients2.google.com/service/update2/crx?response=redirect
//!   &prodversion=<chrome version>&acceptformat=crx2,crx3&x=id%3D<id>%26uc
//! ```
//!
//! This module owns the *policy* half (recognise a store URL, extract and
//! validate the 32-char extension id, build the download URL). The CRX container
//! (protobuf header + signature verification + unzip) is handled in Kotlin, where
//! `java.security` already provides RSA/SHA-256.

/// Extension ids are 32 characters drawn from a–p (the hex alphabet remapped).
#[must_use]
pub fn is_valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

const STORE_HOSTS: [&str; 4] = [
    "chromewebstore.google.com",
    "chrome.google.com",
    "chromewebstore.googleusercontent.com",
    "www.google.com",
];

/// Pull the extension id out of any of the shapes a store link can take:
///
/// * `https://chromewebstore.google.com/detail/<slug>/<id>`
/// * `https://chromewebstore.google.com/detail/<id>`
/// * `https://chrome.google.com/webstore/detail/<slug>/<id>?hl=en`
/// * a bare id pasted by the user
pub fn extension_id_from_url(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_valid_extension_id(trimmed) {
        return Some(trimmed.to_string());
    }

    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);

    let (host_path, _query) = match without_scheme.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (without_scheme, None),
    };
    let host_path = host_path.split('#').next().unwrap_or(host_path);

    let (host, path) = match host_path.split_once('/') {
        Some((h, p)) => (h, p),
        None => (host_path, ""),
    };
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();

    // Only real store hosts are accepted; anything else is not an install link.
    if !STORE_HOSTS
        .iter()
        .any(|h| crate::url_engine::host_matches_domain(&host, h))
    {
        return None;
    }

    path.split('/')
        .rev()
        .find(|seg| is_valid_extension_id(seg))
        .map(str::to_ascii_lowercase)
}

/// Default ABI advertised to the update-check endpoint.
pub const DEFAULT_CRX_ARCH: &str = "arm64";

/// The update-check URL that yields the signed CRX3 for `id`.
///
/// `prodversion` should be a Chrome version string; the store rejects very old
/// ones and may fall back to an XML error body.
#[must_use]
pub fn crx_download_url(id: &str, prodversion: &str) -> String {
    crx_download_url_with_arch(id, prodversion, DEFAULT_CRX_ARCH)
}

/// As [`crx_download_url`], but for a specific device ABI.
///
/// The app ships arm64-v8a, armeabi-v7a and `x86_64` `.so`s, so a hardcoded
/// `arch=arm64` (v2.7.0) described the wrong device on 32-bit and emulator
/// builds.
#[must_use]
pub fn crx_download_url_with_arch(id: &str, prodversion: &str, arch: &str) -> String {
    let arch = normalise_arch(arch);
    format!(
        "https://clients2.google.com/service/update2/crx\
?response=redirect&os=android&arch={arch}&os_arch={arch}&nacl_arch={arch}\
&prod=chromiumcrx&prodchannel=unknown&prodversion={v}&acceptformat=crx2,crx3&x=id%3D{id}%26uc",
        arch = arch,
        v = encode_component(prodversion),
        id = id
    )
}

/// Map an Android ABI name onto the value the store expects.
#[must_use]
fn normalise_arch(arch: &str) -> &'static str {
    match arch.trim().to_ascii_lowercase().as_str() {
        "arm" | "armeabi-v7a" | "armv7" | "armv7-linux-androideabi" => "arm",
        "x86_64" | "x64" | "x86_64-linux-android" => "x86_64",
        "x86" | "i686" | "i686-linux-android" => "x86",
        // Everything else (including aarch64/arm64-v8a, the common case) is arm64.
        _ => "arm64",
    }
}

fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "cjpalhdlnbpafiamejdnhcphjbkeiagm"; // uBlock Origin

    #[test]
    fn accepts_bare_id() {
        assert_eq!(extension_id_from_url(ID), Some(ID.to_string()));
    }

    #[test]
    fn parses_new_store_urls() {
        let slug = format!("https://chromewebstore.google.com/detail/ublock-origin/{ID}");
        assert_eq!(extension_id_from_url(&slug), Some(ID.to_string()));
        let bare = format!("https://chromewebstore.google.com/detail/{ID}");
        assert_eq!(extension_id_from_url(&bare), Some(ID.to_string()));
        let query = format!("https://chromewebstore.google.com/detail/x/{ID}?hl=en&authuser=0");
        assert_eq!(extension_id_from_url(&query), Some(ID.to_string()));
    }

    #[test]
    fn parses_legacy_store_urls() {
        let legacy = format!("https://chrome.google.com/webstore/detail/ublock/{ID}?hl=en");
        assert_eq!(extension_id_from_url(&legacy), Some(ID.to_string()));
    }

    #[test]
    fn rejects_non_store_and_invalid_ids() {
        assert_eq!(
            extension_id_from_url("https://example.com/detail/abc"),
            None
        );
        assert_eq!(extension_id_from_url("hello world"), None);
        // 'q'-'z' are not part of the extension-id alphabet
        assert_eq!(
            extension_id_from_url(
                "https://chromewebstore.google.com/detail/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            ),
            None
        );
    }

    #[test]
    fn builds_the_update_check_url() {
        let url = crx_download_url(ID, "131.0.6778.135");
        assert!(url.starts_with("https://clients2.google.com/service/update2/crx?"));
        assert!(url.contains("prodversion=131.0.6778.135"));
        assert!(url.contains(&format!("x=id%3D{ID}%26uc")));
        assert!(url.contains("acceptformat=crx2,crx3"));
    }

    #[test]
    fn arch_is_carried_into_the_update_check_url() {
        for (abi, expect) in [
            ("arm64-v8a", "arm64"),
            ("armeabi-v7a", "arm"),
            ("x86_64", "x86_64"),
            ("x86", "x86"),
            ("something-odd", "arm64"),
        ] {
            let url = crx_download_url_with_arch(ID, "131.0.6778.135", abi);
            assert!(url.contains(&format!("arch={expect}&")), "{abi} -> {url}");
        }
        // The legacy entry point keeps working for existing callers.
        assert_eq!(
            crx_download_url(ID, "131.0"),
            crx_download_url_with_arch(ID, "131.0", "arm64")
        );
    }

    #[test]
    fn rejects_lookalike_store_hosts() {
        assert_eq!(
            extension_id_from_url(&format!(
                "https://chromewebstore.google.com.evil.io/detail/{ID}"
            )),
            None
        );
        assert_eq!(
            extension_id_from_url(&format!(
                "https://evil.io/?u=https://chromewebstore.google.com/detail/{ID}"
            )),
            None
        );
        assert_eq!(
            extension_id_from_url(&format!("https://chromewebstore.google.com/detail/{ID}")),
            Some(ID.to_string())
        );
    }

    #[test]
    fn empty_and_odd_inputs() {
        assert_eq!(extension_id_from_url(""), None);
        assert_eq!(extension_id_from_url("   "), None);
        assert_eq!(extension_id_from_url("https://"), None);
        assert_eq!(extension_id_from_url("😀😀😀"), None);
    }
}
