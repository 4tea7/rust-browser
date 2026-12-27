//! Ferris Browser — native Rust core (Android JNI).
//!
//! Architecture (inspired by the Rust+WebView browsers on GitHub —
//! Veyra-Browser, Orbit, ducklingWeb, Webview-Rust — and Servo's engine
//! philosophy): a small, fast Rust core owns all policy decisions
//! (URL resolution, blocking, security, MV3 extension matching, tab/history
//! rules) while Android's Chromium System `WebView` does the rendering.
//! This keeps the APK small, the logic unit-testable on host, and the
//! renderer standards-compliant (EME/Widevine, WebGPU, etc. come free).
//!
//! # FFI contract
//!
//! * Every export is panic-guarded ([`crash_guard`]) and returns a defined
//!   fallback (`null` / `0` / `""`) instead of aborting the process. The
//!   release profile no longer sets `panic = "abort"`, which would have turned
//!   any slice-index bug into a hard, undebuggable crash of the browser.
//! * Every export has exactly the `(JNIEnv, JClass, …)` shape JNI expects for a
//!   `@JvmStatic external fun`; the symbol set is checked against
//!   `FerrisNative.kt` by `tools/check-jni.py` in CI.
//! * Strings cross the boundary as UTF-8; invalid UTF-8 degrades to `""` rather
//!   than panicking.

pub mod blocker;
pub mod dnr;
pub mod easylist;
pub mod extension;
pub mod history;
pub mod palette;
pub mod security;
pub mod settings;
pub mod tab_manager;
pub mod url_engine;
mod webstore;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// JNI bindings — class: com.ferris.browser.rust.FerrisNative (companion, @JvmStatic)
// ---------------------------------------------------------------------------

use jni::objects::{JObject, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;

/// Run `body`, converting a panic into `fallback`.
///
/// A Rust panic across an FFI boundary is undefined behaviour in older editions
/// and a process abort with `panic = "abort"`; from the JVM's point of view the
/// browser simply vanishes.  Every export goes through here.
fn crash_guard<T, F: FnOnce() -> T>(fallback: T, body: F) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => fallback,
    }
}

fn jstr_to_string(env: &mut JNIEnv, input: &JString) -> String {
    // get_string returns JavaStr (MUTF-8 → UTF-8); invalid sequences degrade to
    // the empty string instead of panicking.
    match env.get_string(input) {
        Ok(s) => s
            .to_str()
            .map(std::borrow::ToOwned::to_owned)
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

fn string_to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Rule counts are `usize`; saturate instead of wrapping to a negative `int`.
fn count_to_jint(n: usize) -> jint {
    jint::try_from(n).unwrap_or(jint::MAX)
}

fn bool_to_jboolean(b: bool) -> jboolean {
    jboolean::from(b)
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeVersion(
    mut env: JNIEnv,
    _class: JObject,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        string_to_jstring(&mut env, VERSION)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeResolveUrl(
    mut env: JNIEnv,
    _class: JObject,
    input: JString,
    search_template: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let input = jstr_to_string(&mut env, &input);
        let tpl = jstr_to_string(&mut env, &search_template);
        let tpl_ref = if tpl.is_empty() {
            url_engine::DEFAULT_SEARCH_TEMPLATE
        } else {
            tpl.as_str()
        };
        let out = url_engine::resolve_input(&input, tpl_ref);
        string_to_jstring(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeIsProbablyUrl(
    mut env: JNIEnv,
    _class: JObject,
    input: JString,
) -> jboolean {
    crash_guard(0, || {
        let input = jstr_to_string(&mut env, &input);
        bool_to_jboolean(url_engine::is_probably_url(&input))
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeClassifyInput(
    mut env: JNIEnv,
    _class: JObject,
    input: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let input = jstr_to_string(&mut env, &input);
        string_to_jstring(&mut env, url_engine::classify_input(&input))
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeExtractHost(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let url = jstr_to_string(&mut env, &url);
        let host = url_engine::extract_host(&url);
        string_to_jstring(&mut env, &host)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeFaviconUrl(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let url = jstr_to_string(&mut env, &url);
        let out = url_engine::favicon_url(&url);
        string_to_jstring(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeShouldBlockRequest(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jboolean {
    crash_guard(0, || {
        let url = jstr_to_string(&mut env, &url);
        bool_to_jboolean(blocker::should_block_request(&url))
    })
}

/// EasyList/EasyPrivacy text → rule JSON ({"rules":[…],"network":n,…}).
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeFilterParse(
    mut env: JNIEnv,
    _class: JObject,
    text: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let text = jstr_to_string(&mut env, &text);
        let out = easylist::parse_list(&text);
        string_to_jstring(&mut env, &out)
    })
}

/// `EasyList` element-hiding lines → one stylesheet.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeFilterCosmetic(
    mut env: JNIEnv,
    _class: JObject,
    text: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let text = jstr_to_string(&mut env, &text);
        let out = easylist::cosmetic_css(&text);
        string_to_jstring(&mut env, &out)
    })
}

/// Install the built-in filter-list rules (separate from extension rules).
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDnrSetFilters(
    mut env: JNIEnv,
    _class: JObject,
    rules_json: JString,
) -> jint {
    crash_guard(0, || {
        let json = jstr_to_string(&mut env, &rules_json);
        count_to_jint(dnr::set_filters(&json))
    })
}

/// Replace the compiled `declarativeNetRequest` rule set. Returns rule count.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDnrSetRules(
    mut env: JNIEnv,
    _class: JObject,
    rules_json: JString,
) -> jint {
    crash_guard(0, || {
        let json = jstr_to_string(&mut env, &rules_json);
        count_to_jint(dnr::set_rules(&json))
    })
}

/// `""` allow · `"block"` · `"redirect:<url>"` for one request.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDnrDecide(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
    resource_type: JString,
    initiator: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let url = jstr_to_string(&mut env, &url);
        let rtype = jstr_to_string(&mut env, &resource_type);
        let initiator = jstr_to_string(&mut env, &initiator);
        let out = dnr::decide(&url, &rtype, &initiator);
        string_to_jstring(&mut env, &out)
    })
}

/// `{"rules":n,"filters":n,"unsupported":n,"truncated":n}`
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDnrStats(
    mut env: JNIEnv,
    _class: JObject,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let s = dnr::stats();
        string_to_jstring(&mut env, &s)
    })
}

/// Built-in cosmetic stylesheet, used when no filter list is installed.
///
/// This is the fallback `WebViewClients` injects on every page load; until
/// v2.7.1 the export ignored its environment and returned a null pointer, so
/// the fallback silently did nothing and injected the literal text `null`.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeCosmeticCss(
    mut env: JNIEnv,
    _class: JObject,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        string_to_jstring(&mut env, blocker::COSMETIC_CSS)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDangerousExtension(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let url = jstr_to_string(&mut env, &url);
        let ext = security::dangerous_extension(&url);
        string_to_jstring(&mut env, &ext)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeSuspiciousReason(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let url = jstr_to_string(&mut env, &url);
        let reason = security::suspicious_reason(&url);
        string_to_jstring(&mut env, &reason)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeIsCleartextPublic(
    mut env: JNIEnv,
    _class: JObject,
    url: JString,
) -> jboolean {
    crash_guard(0, || {
        let url = jstr_to_string(&mut env, &url);
        bool_to_jboolean(security::is_cleartext_public(&url))
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeMatchPattern(
    mut env: JNIEnv,
    _class: JObject,
    pattern: JString,
    url: JString,
) -> jboolean {
    crash_guard(0, || {
        let pattern = jstr_to_string(&mut env, &pattern);
        let url = jstr_to_string(&mut env, &url);
        bool_to_jboolean(extension::match_pattern(&pattern, &url))
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeParseManifest(
    mut env: JNIEnv,
    _class: JObject,
    manifest_json: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let manifest_json = jstr_to_string(&mut env, &manifest_json);
        let out = match extension::parse_manifest(&manifest_json) {
            Ok(m) => serde_json::json!({
                "name": m.name,
                "version": m.version,
                "description": m.description,
                "manifest_version": m.manifest_version,
                "permissions": m.permissions,
                "host_permissions": m.host_permissions,
                "content_scripts": m.content_scripts.len(),
                "has_popup": m.action.as_ref().and_then(|a| a.default_popup.clone()).unwrap_or_default(),
                "service_worker": m.background.as_ref().and_then(|b| b.service_worker.clone()).unwrap_or_default(),
            })
            .to_string(),
            Err(e) => format!("ERROR: {e}"),
        };
        string_to_jstring(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeInjectionsForUrl(
    mut env: JNIEnv,
    _class: JObject,
    manifests_json: JString,
    url: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let manifests_json = jstr_to_string(&mut env, &manifests_json);
        let url = jstr_to_string(&mut env, &url);
        let injections = extension::injections_for_url(&manifests_json, &url);
        let json = serde_json::to_string(&injections).unwrap_or_else(|_| "[]".into());
        string_to_jstring(&mut env, &json)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeExtensionCanAccess(
    mut env: JNIEnv,
    _class: JObject,
    manifest_json: JString,
    url: JString,
) -> jboolean {
    crash_guard(0, || {
        let manifest_json = jstr_to_string(&mut env, &manifest_json);
        let url = jstr_to_string(&mut env, &url);
        bool_to_jboolean(extension::extension_can_access(&manifest_json, &url))
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeDominantColor(
    mut env: JNIEnv,
    _class: JObject,
    rgba: jni::objects::JByteArray,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        // Read bytes via JNIEnv::get_byte_array_contents is unsafe in 0.21;
        // use the safe conversion through a Vec.
        let bytes: Vec<u8> = env.convert_byte_array(&rgba).unwrap_or_default();
        let hex = palette::dominant_hex(&bytes);
        string_to_jstring(&mut env, &hex)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeSettingsDefault(
    mut env: JNIEnv,
    _class: JObject,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let json = settings::Settings::default().to_json();
        string_to_jstring(&mut env, &json)
    })
}

/// Extract a 32-char extension id from a store URL (empty string when none).
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeWebStoreId(
    mut env: JNIEnv,
    _class: JObject,
    input: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let input = jstr_to_string(&mut env, &input);
        let id = webstore::extension_id_from_url(&input).unwrap_or_default();
        string_to_jstring(&mut env, &id)
    })
}

/// Update-check URL that returns the signed CRX3 for an extension id.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeCrxUrl(
    mut env: JNIEnv,
    _class: JObject,
    id: JString,
    prodversion: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let id = jstr_to_string(&mut env, &id);
        let prodversion = jstr_to_string(&mut env, &prodversion);
        if !webstore::is_valid_extension_id(&id) {
            return string_to_jstring(&mut env, "ERROR: invalid extension id");
        }
        let url = webstore::crx_download_url(&id, &prodversion);
        string_to_jstring(&mut env, &url)
    })
}

/// As `nativeCrxUrl`, but for a specific device ABI (`arm64-v8a`, `armeabi-v7a`,
/// `x86_64`, `x86`). The v2.7.0 export always advertised `arch=arm64`.
#[no_mangle]
pub extern "system" fn Java_com_ferris_browser_rust_FerrisNative_nativeCrxUrlForArch(
    mut env: JNIEnv,
    _class: JObject,
    id: JString,
    prodversion: JString,
    arch: JString,
) -> jstring {
    crash_guard(std::ptr::null_mut(), || {
        let id = jstr_to_string(&mut env, &id);
        let prodversion = jstr_to_string(&mut env, &prodversion);
        let arch = jstr_to_string(&mut env, &arch);
        if !webstore::is_valid_extension_id(&id) {
            return string_to_jstring(&mut env, "ERROR: invalid extension id");
        }
        let url = webstore::crx_download_url_with_arch(&id, &prodversion, &arch);
        string_to_jstring(&mut env, &url)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_the_package_version() {
        // Replaces a const-true assertion (`!VERSION.is_empty()`) that could
        // never fail: this one actually checks the version string is usable.
        assert!(VERSION.split('.').count() >= 2, "VERSION = {VERSION}");
        assert!(VERSION.chars().next().unwrap().is_ascii_digit());
    }

    #[test]
    fn release_size_of_the_policy_pipeline() {
        // Omnibox -> block -> security -> extension, the full native pipeline.
        let url = url_engine::resolve_input("example.com", url_engine::DEFAULT_SEARCH_TEMPLATE);
        assert_eq!(url, "https://example.com");
        assert!(!blocker::should_block_request(&url));
        assert!(blocker::should_block_request(
            "https://www.google-analytics.com/collect?v=1"
        ));
        assert_eq!(security::dangerous_extension("https://x.com/a.apk"), "apk");
        assert!(extension::match_pattern("*://*/*", &url));
    }

    #[test]
    fn crash_guard_converts_panics_into_fallbacks() {
        assert_eq!(crash_guard(0i32, || panic!("boom")), 0);
        assert_eq!(crash_guard(-1i32, || 7), 7);
        // A panic must not poison later calls.
        assert_eq!(crash_guard(42i32, || 1), 1);
    }

    #[test]
    fn cosmetic_css_fallback_is_a_real_stylesheet() {
        // The export itself needs a JNIEnv, so assert on the constant it serves.
        assert!(blocker::COSMETIC_CSS.contains("display:none"));
    }
}
