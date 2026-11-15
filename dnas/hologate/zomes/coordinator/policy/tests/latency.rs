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

/// Median time of a read-only `get_decision`, called (a) as the AI agent
/// through its cap grant and (b) as the principal, who needs no grant.
async fn time_reads(gate: &Gate, decision: &holochain::prelude::ActionHash) -> (Duration, Duration) {
    let mut as_agent = Vec::new();
    let mut as_principal = Vec::new();
    for _ in 0..30 {
        let t = Instant::now();
        assert!(gate.get_decision(decision).await.is_some());
        as_agent.push(t.elapsed());
        let t = Instant::now();
        let view: Option<policy::DecisionView> =
            gate.conductor.call(&gate.zome, "get_decision", decision.clone()).await;
        assert!(view.is_some());
        as_principal.push(t.elapsed());
    }
    (median(&as_agent), median(&as_principal))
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
    // 200 by default (the spec's figure). Set HOLOGATE_BENCH_N for a longer
    // run to see how latency behaves as the chain grows.
    let n: usize = std::env::var("HOLOGATE_BENCH_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    #[allow(non_snake_case)]
    let N = n;

    let gate = Gate::start(false).await;
    // Room for all the calls: $1.00 each, Yellow tier, allowed merchant.
    let mandate = gate
        .create_mandate(TaskMandate { max_total: 100_000_000, ..gate.mandate() })
        .await;

    let mut first_decision = None;
    for _ in 0..WARMUP {
        let view = gate.request(&mandate, spend(100)).await;
        assert_eq!(view.outcome, Outcome::Allowed);
        first_decision.get_or_insert(view.decision);
    }
    let first_decision = first_decision.unwrap();
    // A read-only call, timed before and after, separates the cost of the
    // conductor handling any zome call from the cost of request_action itself.
    let read_before = time_reads(&gate, &first_decision).await;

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
    let read_after = time_reads(&gate, &first_decision).await;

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
    println!(
        "read-only get_decision as the agent (cap grant) p50: {:.2} ms before the run, {:.2} ms after",
        ms(read_before.0),
        ms(read_after.0)
    );
    println!(
        "read-only get_decision as the principal p50:         {:.2} ms before the run, {:.2} ms after",
        ms(read_before.1),
        ms(read_after.1)
    );
    println!("agent-side ed25519 signing p50 {:.3} ms (not included above)", ms(percentile(&sign_samples, 50.0)));
    println!("wall time for {N} calls: {:.2} s\n", total.as_secs_f64());
}

/// Diagnostic: which primitive gets slower as the chain grows? Uses the
/// test-only DNA, which has small probe functions. Not part of the benchmark.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "diagnostic; run by hand"]
async fn diagnose_growth() {
    use holochain::prelude::*;
    let gate = Gate::start(true).await;
    let mandate = gate
        .create_mandate(TaskMandate { max_total: 100_000_000, ..gate.mandate() })
        .await;
    let first = gate.request(&mandate, spend(100)).await;
    let grant_entry = EntryHash::with_data_sync(&Entry::try_from(&policy_integrity::ExecutionGrant {
        decision: first.decision.clone(),
        countersign: None,
    }).unwrap());

    async fn probe(gate: &Gate, first: &policy::DecisionView, grant_entry: &EntryHash) {
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        macro_rules! time {
            ($name:expr, $out:ty, $f:expr, $payload:expr) => {{
                let mut v = Vec::new();
                for _ in 0..30 {
                    let t = Instant::now();
                    let _: $out = gate.conductor.call(&gate.zome, $f, $payload).await;
                    v.push(t.elapsed());
                }
                println!("  {:<28} p50 {:.2} ms", $name, ms(median(&v)));
            }};
        }
        time!("no-op zome call", (), "debug_noop", ());
        time!("agent_info", u32, "debug_agent_info", ());
        time!("get by action hash", bool, "debug_get_action", first.decision.clone());
        time!("get by entry hash", bool, "debug_get_entry", grant_entry.clone());
        time!("walk back 8 actions", u32, "debug_activity", 8u32);
    }

    println!("\n=== chain of a few records ===");
    probe(&gate, &first, &grant_entry).await;
    for _ in 0..1000 {
        gate.request(&mandate, spend(100)).await;
    }
    println!("=== after 1000 more requests (3000 more records) ===");
    probe(&gate, &first, &grant_entry).await;
}
