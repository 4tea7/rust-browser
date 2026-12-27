//! Offline throughput benchmark for the blocking pipeline.
//!
//! No dev-dependencies (the crate has none by design), so it runs anywhere:
//!
//! ```text
//! cargo run --release --example blocker_bench
//! ```
//!
//! It builds a synthetic EasyList-sized rule set (~90 k network filters, which
//! is what a real `EasyList` + `EasyPrivacy` install compiles to), then measures:
//!
//! 1. compile time for the list,
//! 2. per-request decision cost for a *blocked* and a *clean* request,
//! 3. the cost of the built-in suffix blocker.
//!
//! These are the numbers that decide whether page loads feel instant, so they
//! belong in the repo next to the code instead of in a blog post.

use ferris_core::{blocker, dnr, easylist};
use std::time::Instant;

fn synthetic_list(n: usize) -> String {
    let mut s = String::with_capacity(n * 48);
    s.push_str("! Title: synthetic EasyList\n[Adblock Plus 2.0]\n");
    for i in 0..n {
        match i % 5 {
            0 => s.push_str(&format!("||ad{i}.tracker-example.com^\n")),
            1 => s.push_str(&format!("||ads{i}.example.net^$script,third-party\n")),
            2 => s.push_str(&format!("/banners{i}/*/300x250^$image\n")),
            3 => s.push_str(&format!("||cdn{i}.example.org/ads/*\n")),
            _ => s.push_str(&format!("&ad_slot={i}&\n")),
        }
    }
    s
}

fn bench(label: &str, iterations: u32, mut f: impl FnMut() -> usize) {
    // Warm up so the first (cold-cache) iteration does not skew the average.
    for _ in 0..(iterations / 10).max(1) {
        f();
    }
    let start = Instant::now();
    let mut hits = 0usize;
    for _ in 0..iterations {
        hits += f();
    }
    let elapsed = start.elapsed();
    let per = elapsed.as_secs_f64() / f64::from(iterations);
    println!(
        "{label:<48} {:>9.2} µs/op   {:>10.0} ops/s   ({hits} hits)",
        per * 1e6,
        1.0 / per
    );
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(90_000);
    let list = synthetic_list(n);

    let start = Instant::now();
    let parsed = easylist::parse_list(&list);
    let parse_ms = start.elapsed().as_secs_f64() * 1e3;

    // Benchmark tooling: fail loudly if the parser ever returns non-JSON.
    let Ok(rules) = serde_json::from_str::<serde_json::Value>(&parsed) else {
        eprintln!("BUG: easylist::parse_list did not produce JSON");
        std::process::exit(2);
    };
    let rules_json = rules["rules"].to_string();

    let start = Instant::now();
    let installed = dnr::set_filters(&rules_json);
    let compile_ms = start.elapsed().as_secs_f64() * 1e3;

    println!(
        "filter list: {n} lines → {installed} rules (network {} / cosmetic {} / scoped {} / skipped {})",
        rules["network"], rules["cosmetic"], rules["cosmetic_scoped"], rules["skipped"]
    );
    println!(
        "compile: EasyList text → DNR rules {parse_ms:.1} ms, JSON → engine {compile_ms:.1} ms\n"
    );

    // URLs chosen to actually hit the synthetic rules (ad<N> is only generated
    // when N % 5 == 0, ads<N> when N % 5 == 1, banners<N> when N % 5 == 2).
    let blocked = "https://ad1230.tracker-example.com/pixel.js";
    let clean = "https://news.example.com/assets/app.9f3c1.js";
    let third_party_blocked = "https://ads1231.example.net/sdk.js";
    let banner_blocked = "https://cdn.example.com/banners1232/slot/300x250/banner.png";

    // Sanity: a benchmark that never matches measures nothing.
    assert_eq!(
        dnr::decide(blocked, "script", "https://news.example.com/"),
        "block"
    );
    assert_eq!(
        dnr::decide(third_party_blocked, "script", "https://news.example.com/"),
        "block"
    );
    assert_eq!(
        dnr::decide(banner_blocked, "image", "https://news.example.com/"),
        "block"
    );
    assert!(dnr::decide(clean, "script", "https://news.example.com/").is_empty());

    bench("dnr::decide (blocked, no initiator)", 2_000, || {
        usize::from(dnr::decide(blocked, "script", "https://news.example.com/") == "block")
    });
    bench("dnr::decide (blocked, 90k rules)", 2_000, || {
        usize::from(
            dnr::decide(third_party_blocked, "script", "https://news.example.com/") == "block",
        )
    });
    bench("dnr::decide (path+banner rule)", 2_000, || {
        usize::from(dnr::decide(banner_blocked, "image", "https://news.example.com/") == "block")
    });
    bench("dnr::decide (clean miss)", 1_000, || {
        usize::from(!dnr::decide(clean, "script", "https://news.example.com/").is_empty())
    });
    bench("blocker::should_block_request", 20_000, || {
        usize::from(blocker::should_block_request(blocked))
    });

    println!("\nBudget: a page issues 50-150 subresource requests; keep the miss path");
    println!("in the low microseconds so the whole page stays under ~1 ms of blocking.");
}
