//! Adaptive palette extraction: dominant color from raw RGBA pixels.
//! Used to tint the browser chrome to match wallpaper / page favicons.

use std::collections::HashMap;

/// Quantize pixels into 5-bit-per-channel buckets and return the most
/// frequent bucket as `#RRGGBB`. Input is packed RGBA bytes.
///
/// Ties break on the packed bucket value rather than on hash-map order, so the
/// same bitmap always yields the same accent colour (the old implementation
/// could return a different colour on every launch).
#[must_use]
pub fn dominant_hex(rgba: &[u8]) -> String {
    if rgba.len() < 4 {
        return "#6750A4".into(); // Material baseline seed
    }
    let mut counts: HashMap<u32, u32> = HashMap::new();
    for px in rgba.chunks_exact(4) {
        let (r, g, b, a) = (px[0], px[1], px[2], px[3]);
        if a < 128 {
            continue; // skip transparent
        }
        let key = ((u32::from(r) >> 3) << 10) | ((u32::from(g) >> 3) << 5) | (u32::from(b) >> 3);
        *counts.entry(key).or_insert(0) += 1;
    }
    let Some((&best, _)) = counts
        .iter()
        .max_by_key(|(bucket, count)| (**count, **bucket))
    else {
        return "#6750A4".into();
    };
    let r = (((best >> 10) & 0x1F) << 3) as u8;
    let g = (((best >> 5) & 0x1F) << 3) as u8;
    let b = ((best & 0x1F) << 3) as u8;
    format!("#{r:02X}{g:02X}{b:02X}")
}

/// Relative luminance (WCAG) of a `#RRGGBB` color — for picking light/dark chrome.
///
/// `None` for anything that is not a 6-digit hex colour; the old `0.0` return
/// was indistinguishable from black.
#[must_use]
#[allow(clippy::many_single_char_names)] // r/g/b mirror the sRGB formula
pub fn luminance(hex: &str) -> Option<f64> {
    let h = hex.trim().trim_start_matches('#');
    if h.len() != 6 {
        return None;
    }
    let Ok(v) = u32::from_str_radix(h, 16) else {
        return None;
    };
    let (r, g, b) = (
        f64::from((v >> 16) & 0xFF) / 255.0,
        f64::from((v >> 8) & 0xFF) / 255.0,
        f64::from(v & 0xFF) / 255.0,
    );
    let lin = |c: f64| {
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    Some(0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b))
}

/// WCAG contrast ratio between two `#RRGGBB` colours, when both are valid.
#[must_use]
pub fn contrast_ratio(a: &str, b: &str) -> Option<f64> {
    let (la, lb) = (luminance(a)?, luminance(b)?);
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dominant_color() {
        // 3 red pixels, 1 blue pixel -> red wins
        let rgba = [
            255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 0, 0, 255, 255,
        ];
        let hex = dominant_hex(&rgba);
        assert!(hex.starts_with("#F8"), "{hex}"); // quantized 248
        assert_eq!(dominant_hex(&[]), "#6750A4");
    }

    #[test]
    fn luminance_range() {
        assert!(luminance("#FFFFFF").unwrap() > 0.9);
        assert!(luminance("#000000").unwrap() < 0.1);
        assert_eq!(luminance("not-a-colour"), None);
        assert_eq!(luminance("#FFF"), None);
    }

    #[test]
    fn dominant_colour_is_deterministic() {
        // Two buckets with equal counts: the result must not depend on hash order.
        let rgba = [
            255, 0, 0, 255, 0, 0, 255, 255, // red
            0, 0, 255, 255, 255, 0, 0, 255, // blue
        ];
        let first = dominant_hex(&rgba);
        for _ in 0..32 {
            assert_eq!(dominant_hex(&rgba), first);
        }
    }

    #[test]
    fn transparent_pixels_are_ignored() {
        let rgba = [255, 0, 0, 0, 0, 255, 0, 255];
        assert!(dominant_hex(&rgba).starts_with("#00"));
    }

    #[test]
    fn contrast_ratio_is_bounded() {
        let r = contrast_ratio("#FFFFFF", "#000000").unwrap();
        assert!((r - 21.0).abs() < 0.01, "{r}");
        assert_eq!(contrast_ratio("#FFFFFF", "oops"), None);
    }
}
