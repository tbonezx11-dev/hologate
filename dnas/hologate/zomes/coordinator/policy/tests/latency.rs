//! Spec 7.3: latency of `request_action`. Recorded, not gated.
//!
//! Run with `npm run bench` inside `nix develop`. Ignored in the normal test
//! run so it does not slow it down.

mod common;
use common::*;

use policy_integrity::hologate_policy::{Outcome, TaskMandate};
use std::time::{Duration, Instant};

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn median(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort();
    percentile(&sorted, 50.0)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark; run with `npm run bench`"]
async fn latency_200_sequential_request_action() {
    const WARMUP: usize = 20;
    const N: usize = 200;

    let gate = Gate::start(false).await;
    // Room for all the calls: $1.00 each, Yellow tier, allowed merchant.
    let mandate = gate
        .create_mandate(TaskMandate { max_total: 1_000_000, ..gate.mandate() })
        .await;

    for _ in 0..WARMUP {
        let view = gate.request(&mandate, spend(100)).await;
        assert_eq!(view.outcome, Outcome::Allowed);
    }

    let mut samples = Vec::with_capacity(N);
    let mut sign_samples = Vec::with_capacity(N);
    let started = Instant::now();
    for _ in 0..N {
        let t0 = Instant::now();
        let request = gate.signed_request(&gate.agent, &mandate, spend(100));
        let t1 = Instant::now();
        let view = gate.submit(request).await.unwrap();
        let t2 = Instant::now();
        assert_eq!(view.outcome, Outcome::Allowed);
        assert!(view.grant.is_some());
        sign_samples.push(t1 - t0);
        samples.push(t2 - t1);
    }
    let total = started.elapsed();

    let in_order = samples.clone();
    samples.sort();
    sign_samples.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let mean = samples.iter().sum::<Duration>() / N as u32;
    println!("\n=== request_action latency: {N} sequential calls, Yellow-tier allowed spend ===");
    println!("warm-up calls discarded: {WARMUP}");
    println!("min  {:.2} ms", ms(samples[0]));
    println!("p50  {:.2} ms", ms(percentile(&samples, 50.0)));
    println!("p95  {:.2} ms", ms(percentile(&samples, 95.0)));
    println!("p99  {:.2} ms", ms(percentile(&samples, 99.0)));
    println!("max  {:.2} ms", ms(samples[N - 1]));
    println!("mean {:.2} ms", ms(mean));
    println!(
        "first 20 measured calls p50 {:.2} ms, last 20 p50 {:.2} ms (the chain grows by 3 records per call)",
        ms(median(&in_order[..20])),
        ms(median(&in_order[N - 20..]))
    );
    println!("agent-side ed25519 signing p50 {:.3} ms (not included above)", ms(percentile(&sign_samples, 50.0)));
    println!("wall time for {N} calls: {:.2} s\n", total.as_secs_f64());
}
