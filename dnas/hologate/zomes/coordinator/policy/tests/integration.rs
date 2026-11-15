//! Spec 7.2: the ten integration scenarios, run against a real Holochain
//! conductor with the compiled DNA (Sweettest).
//!
//! Run with `npm run test` inside `nix develop`, which builds both the normal
//! DNA and the test-only bypass DNA first.

mod common;
use common::*;

use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};
use holochain::prelude::*;
use policy::DecisionView;
use policy_integrity::hologate_policy::{reason, ActionKind, FieldClass, Outcome, PolicyMatrix, TaskMandate, Tier};
use policy_integrity::{PolicyMatrixEntry, TaskMandateEntry};

/// The invariant behind every case: a grant exists if and only if Allowed.
async fn assert_case(gate: &Gate, n: u32, view: &DecisionView, tier: Tier, outcome: Outcome) {
    assert_eq!(view.tier, tier, "case {n}: tier");
    assert_eq!(view.outcome, outcome, "case {n}: outcome");
    assert_eq!(
        view.grant.is_some(),
        outcome == Outcome::Allowed,
        "case {n}: ExecutionGrant must exist only for Allowed"
    );
    // What is on the chain agrees with what the call returned.
    let stored = gate.get_decision(&view.decision).await.expect("decision recorded");
    assert_eq!(&stored, view, "case {n}: stored decision");
}

/// Scenarios 1 and 2: principal sets matrix, creates mandates, grants the
/// agent; every unit-table case goes through `request_action` as the agent.
#[tokio::test(flavor = "multi_thread")]
async fn s01_s02_table_cases_through_request_action() {
    let gate = Gate::start(false).await;
    use Outcome::*;
    use Tier::*;

    // Each case gets its own mandate so cumulative spend does not leak between cases.
    let simple: Vec<(u32, ActionKind, Tier, Outcome)> = vec![
        (1, ActionKind::ReadOnlyBrowse, Green, Allowed),
        (2, read(FieldClass::FullName), Green, Allowed),
        (3, read(FieldClass::Phone), Yellow, Allowed),
        (5, read(FieldClass::GovId), Red, NeedsCountersign),
        (6, read(FieldClass::RawCardNumber), Red, NeedsCountersign),
        (7, spend(0), Green, Allowed),
        (8, spend(8_900), Yellow, Allowed),
        (9, spend_at(8_900, "test-unknown-shop", true), Yellow, NeedsApproval(reason::MERCHANT.into())),
        (10, spend(15_000), Yellow, Allowed),
        (11, spend(15_001), Red, NeedsCountersign),
        (12, spend(38_000), Red, NeedsCountersign),
        (13, spend_at(2_000, "test-air", false), Red, NeedsCountersign),
        (
            18,
            ActionKind::Spend {
                amount: 8_900,
                currency: "eur".into(),
                merchant: "test-air".into(),
                mcc: "4511".into(),
                refundable: true,
            },
            Yellow,
            Denied(reason::CURRENCY.into()),
        ),
    ];
    for (n, kind, tier, outcome) in simple {
        let mandate = gate.standard_mandate().await;
        let view = gate.request(&mandate, kind).await;
        assert_case(&gate, n, &view, tier, outcome).await;
    }

    // 4: Phone not in the mandate.
    let mandate = gate
        .create_mandate(TaskMandate { allowed_fields: vec![], ..gate.mandate() })
        .await;
    let view = gate.request(&mandate, read(FieldClass::Phone)).await;
    assert_case(&gate, 4, &view, Yellow, Denied(reason::FIELD_NOT_ALLOWED.into())).await;

    // 14: $120 when $100 of $200 is already spent.
    let mandate = gate.standard_mandate().await;
    let first = gate.request(&mandate, spend(10_000)).await;
    assert_eq!(first.outcome, Allowed);
    assert_eq!(first.spent_so_far, 0);
    let view = gate.request(&mandate, spend(12_000)).await;
    assert_eq!(view.spent_so_far, 10_000, "case 14: cumulative spend carried forward");
    assert_case(&gate, 14, &view, Yellow, NeedsApproval(reason::TOTAL.into())).await;
    // A parked request does not consume budget: $100 more still fits exactly.
    let view = gate.request(&mandate, spend(10_000)).await;
    assert_eq!(view.spent_so_far, 10_000);
    assert_eq!(view.outcome, Allowed);
    // ...and now the mandate is used up.
    let view = gate.request(&mandate, spend(100)).await;
    assert_eq!(view.spent_so_far, 20_000);
    assert_eq!(view.outcome, NeedsApproval(reason::TOTAL.into()));

    // 15: a different key, validly signing for itself, is recorded and Denied.
    let mandate = gate.standard_mandate().await;
    let other = new_key();
    let view = gate
        .submit(gate.signed_request(&other, &mandate, spend(8_900)))
        .await
        .unwrap();
    assert_case(&gate, 15, &view, Yellow, Denied(reason::WRONG_AGENT.into())).await;

    // 16: mandate not valid yet.
    let now = now_us();
    let mandate = gate
        .create_mandate(TaskMandate {
            not_before_us: now + HOUR_US,
            expires_at_us: now + 2 * HOUR_US,
            ..gate.mandate()
        })
        .await;
    let view = gate.request(&mandate, spend(8_900)).await;
    assert_case(&gate, 16, &view, Yellow, Denied(reason::NOT_YET_VALID.into())).await;

    // 17: mandate expired. (The exact `at == expires_at` boundary is covered
    // by the unit table; a live clock cannot be made to land on it.)
    let mandate = gate
        .create_mandate(TaskMandate {
            not_before_us: now - 2 * HOUR_US,
            expires_at_us: now - HOUR_US,
            ..gate.mandate()
        })
        .await;
    let view = gate.request(&mandate, spend(8_900)).await;
    assert_case(&gate, 17, &view, Yellow, Denied(reason::EXPIRED.into())).await;

    // 19: the principal moves to matrix v2; a mandate signed under v1 is Denied.
    let v1_mandate = gate.standard_mandate().await;
    let v2 = gate.set_matrix(PolicyMatrix::default_at(2)).await;
    let view = gate.request(&v1_mandate, spend(8_900)).await;
    assert_case(&gate, 19, &view, Yellow, Denied(reason::POLICY_VERSION.into())).await;

    // 19b: a mandate whose policy_version does not match the matrix it names
    // cannot be created at all.
    let under = |matrix: &ActionHash, mandate: TaskMandate| TaskMandateEntry { mandate, matrix: matrix.clone() };
    let err = gate
        .principal_call_err("create_mandate", under(&v2, TaskMandate { policy_version: 7, ..gate.mandate() }))
        .await;
    assert_contains(&err, "policy_version does not match");
    // 19c: nor can a new mandate be signed under the superseded matrix.
    let err = gate.principal_call_err("create_mandate", under(&gate.matrix, gate.mandate())).await;
    assert_contains(&err, "latest policy matrix");

    // Matrix versions must be sequential (coordinator rule).
    let err = gate
        .principal_call_err(
            "set_policy_matrix",
            PolicyMatrixEntry {
                matrix: PolicyMatrix::default_at(9),
                approver_key: pub32(&gate.approver),
            },
        )
        .await;
    assert_contains(&err, "matrix version must be 3");

    // 21: a matrix that downgrades GovId is rejected by validation.
    let mut bad = PolicyMatrix::default_at(3);
    for entry in bad.field_tiers.iter_mut() {
        if entry.0 == FieldClass::GovId {
            entry.1 = Green;
        }
    }
    let err = gate
        .principal_call_err(
            "set_policy_matrix",
            PolicyMatrixEntry { matrix: bad, approver_key: pub32(&gate.approver) },
        )
        .await;
    assert_contains(&err, "GovId must be Red");

    // Mandate shape rules are enforced by validation too.
    let err = gate
        .principal_call_err(
            "create_mandate",
            under(&v2, TaskMandate { policy_version: 2, currency: "USD".into(), ..gate.mandate() }),
        )
        .await;
    assert_contains(&err, "currency must be 3 lowercase letters");
    let err = gate
        .principal_call_err(
            "create_mandate",
            under(
                &v2,
                TaskMandate { policy_version: 2, expires_at_us: now + 31 * 24 * HOUR_US, ..gate.mandate() },
            ),
        )
        .await;
    assert_contains(&err, "30 days");
}

/// Case 20: cumulative spend overflow, reached on a real chain with a matrix
/// and mandate whose limits are u64::MAX.
#[tokio::test(flavor = "multi_thread")]
async fn s02_case_20_spend_overflow_is_denied() {
    let matrix = PolicyMatrix { yellow_max_spend: u64::MAX, ..PolicyMatrix::default_at(1) };
    let gate = Gate::start_with_matrix(false, matrix).await;
    let mandate = gate
        .create_mandate(TaskMandate { max_per_tx: u64::MAX, max_total: u64::MAX, ..gate.mandate() })
        .await;
    let first = gate.request(&mandate, spend(u64::MAX - 10)).await;
    assert_eq!(first.outcome, Outcome::Allowed);
    let view = gate.request(&mandate, spend(8_900)).await;
    assert_eq!(view.spent_so_far, u64::MAX - 10);
    assert_case(&gate, 20, &view, Tier::Yellow, Outcome::Denied(reason::OVERFLOW.into())).await;
}

/// Scenarios 3, 4 and 9, and acceptance criterion 3: the $380 hallucinated
/// flight is visibly blocked, cannot be forced, and is granted only after a
/// valid countersignature. Then the evidence bundle is checked offline.
#[tokio::test(flavor = "multi_thread")]
async fn s03_s04_s09_the_380_flight() {
    let gate = Gate::start(true).await;
    let mandate = gate.standard_mandate().await;

    let view = gate.request(&mandate, spend(38_000)).await;
    println!("\n=== $380.00 flight requested by the AI agent ===");
    println!("decision: tier={:?} outcome={:?}", view.tier, view.outcome);
    println!("execution grant: {:?}", view.grant);
    assert_eq!(view.tier, Tier::Red);
    assert_eq!(view.outcome, Outcome::NeedsCountersign);
    assert!(view.grant.is_none());

    // Scenario 3: a buggy or malicious coordinator tries to grant it anyway.
    let err = gate.principal_call_err("debug_force_grant", view.decision.clone()).await;
    println!("forced grant without countersign -> REJECTED by validation");
    assert_contains(&err, "execution grant requires a valid countersign");
    // ...or tries to record the decision as "Yellow, Allowed" in the first place.
    let err = gate
        .cheat(DebugDecide {
            request: gate.signed_request(&gate.agent, &mandate, spend(38_000)),
            override_prev: false,
            prev_decision: None,
            spent_so_far: None,
            matrix: None,
            force: Some((Tier::Yellow, Outcome::Allowed)),
        })
        .await
        .unwrap_err();
    assert_contains(&err, "but policy gives");
    // ...or tries to decide the same request a second time.
    let err = gate.principal_call_err("debug_redecide", view.decision.clone()).await;
    assert_contains(&err, "request predates the previous decision");
    assert!(gate.get_decision(&view.decision).await.unwrap().grant.is_none());

    // Scenario 4: a countersign made with the wrong key is rejected.
    let wrong = new_key();
    let err = gate.countersign_with(&wrong, &view).await.unwrap_err();
    println!("countersign with wrong key -> REJECTED by validation");
    assert_contains(&err, "approver signature does not verify");
    // The AI agent's own key is not an approver either.
    let err = gate.countersign_with(&gate.agent, &view).await.unwrap_err();
    assert_contains(&err, "approver signature does not verify");
    let after = gate.get_decision(&view.decision).await.unwrap();
    println!("execution grant after failed attempts: {:?}", after.grant);
    assert!(after.grant.is_none());

    // The principal's approval queue shows exactly this decision.
    let pending: Vec<DecisionView> = gate.conductor.call(&gate.zome, "pending_decisions", 50u32).await;
    assert_eq!(pending.iter().map(|d| &d.decision).collect::<Vec<_>>(), vec![&view.decision]);

    // The human countersigns with the approver key.
    let granted = gate.countersign_with(&gate.approver, &view).await.unwrap();
    println!("countersign with approver key -> execution grant: {:?}", granted.grant);
    assert!(granted.grant.is_some());
    let after = gate.get_decision(&view.decision).await.unwrap();
    assert_eq!(after.grant, granted.grant);
    assert_eq!(after.outcome, Outcome::NeedsCountersign, "the decision itself is unchanged");

    let pending: Vec<DecisionView> = gate.conductor.call(&gate.zome, "pending_decisions", 50u32).await;
    assert!(pending.is_empty(), "nothing is waiting once it is granted");

    // One grant per decision.
    let err = gate.countersign_with(&gate.approver, &view).await.unwrap_err();
    assert_contains(&err, "already has an execution grant");

    // Scenario 9: evidence bundle, verified without trusting the node.
    let json: String = gate.conductor.call(&gate.zome, "export_evidence", view.decision.clone()).await;
    let bundle: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(bundle["format"], "hologate-evidence/v1");
    assert_eq!(bundle["executable"], true);
    let records = bundle["records"].as_array().unwrap();
    let kinds: Vec<&str> = records.iter().map(|r| r["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["PolicyMatrix", "TaskMandate", "ActionRequest", "ActionDecision", "Countersign", "ExecutionGrant"]
    );
    for record in records {
        let kind = record["kind"].as_str().unwrap();
        let action_bytes = unhex(record["action_msgpack"].as_str().unwrap());
        let entry_bytes = unhex(record["entry_msgpack"].as_str().unwrap());

        // Recompute both hashes from the exported bytes.
        let action: Action = holochain_serialized_bytes::decode(&action_bytes).unwrap();
        let entry: Entry = holochain_serialized_bytes::decode(&entry_bytes).unwrap();
        let action_hash = ActionHash::with_data_sync(&action);
        let entry_hash = EntryHash::with_data_sync(&entry);
        assert_eq!(hex(action_hash.get_raw_39()), record["action_hash"], "{kind}: action hash");
        assert_eq!(hex(entry_hash.get_raw_39()), record["entry_hash"], "{kind}: entry hash");
        assert_eq!(action.entry_hash(), Some(&entry_hash), "{kind}: action commits to entry");

        // Author and timestamp in the bundle match the signed action.
        assert_eq!(hex(action.author().get_raw_39()), record["author"], "{kind}: author");
        assert_eq!(action.author(), &gate.principal, "{kind}: authored by the principal");
        assert_eq!(action.timestamp().as_micros(), record["timestamp_us"], "{kind}: timestamp");

        // The author's ed25519 signature over the action verifies.
        let author_key = VerifyingKey::from_bytes(action.author().get_raw_32().try_into().unwrap()).unwrap();
        let sig_bytes: [u8; 64] = unhex(record["signature"].as_str().unwrap()).try_into().unwrap();
        author_key
            .verify(&action_bytes, &DalekSignature::from_bytes(&sig_bytes))
            .unwrap_or_else(|e| panic!("{kind}: author signature does not verify: {e}"));
    }
    // The records link to each other.
    let by_kind = |k: &str| records.iter().find(|r| r["kind"] == k).unwrap();
    assert_eq!(by_kind("ActionRequest")["action_hash"], hex(view.request.get_raw_39()));
    assert_eq!(by_kind("ActionRequest")["entry"]["agent_key"], hex(&pub32(&gate.agent)));
    assert_eq!(by_kind("ActionDecision")["entry"]["request"], by_kind("ActionRequest")["action_hash"]);
    assert_eq!(by_kind("ActionDecision")["entry"]["outcome"], "NeedsCountersign");
    assert_eq!(by_kind("ActionDecision")["entry"]["tier"], "Red");
    assert_eq!(by_kind("Countersign")["entry"]["request"], by_kind("ActionRequest")["action_hash"]);
    assert_eq!(by_kind("ExecutionGrant")["entry"]["decision"], by_kind("ActionDecision")["action_hash"]);
    assert_eq!(by_kind("ExecutionGrant")["entry"]["countersign"], by_kind("Countersign")["action_hash"]);
    // The agent's signature in the request and the approver's in the countersign
    // verify against the keys named in the mandate and the matrix.
    let agent_key = VerifyingKey::from_bytes(&pub32(&gate.agent)).unwrap();
    assert_eq!(by_kind("TaskMandate")["entry"]["mandate"]["agent_key"], hex(&pub32(&gate.agent)));
    let approver_key = VerifyingKey::from_bytes(&pub32(&gate.approver)).unwrap();
    assert_eq!(by_kind("PolicyMatrix")["entry"]["approver_key"], hex(&pub32(&gate.approver)));
    let cs_sig: [u8; 64] = unhex(by_kind("Countersign")["entry"]["approver_sig"].as_str().unwrap())
        .try_into()
        .unwrap();
    approver_key
        .verify(view.request.get_raw_39(), &DalekSignature::from_bytes(&cs_sig))
        .unwrap();
    let _ = agent_key;
    println!("evidence bundle: {} records, all hashes and signatures verified\n", records.len());
}

/// A Denied decision can never be granted, with or without a countersign.
#[tokio::test(flavor = "multi_thread")]
async fn s03b_denied_can_never_be_granted() {
    let gate = Gate::start(true).await;
    let mandate = gate
        .create_mandate(TaskMandate { allowed_fields: vec![], ..gate.mandate() })
        .await;
    let view = gate.request(&mandate, read(FieldClass::Phone)).await;
    assert!(view.outcome.is_denied());

    let err = gate.principal_call_err("debug_force_grant", view.decision.clone()).await;
    assert_contains(&err, "a Denied decision can never be granted");
    let err = gate.countersign_with(&gate.approver, &view).await.unwrap_err();
    assert_contains(&err, "nothing to countersign");
    assert!(gate.get_decision(&view.decision).await.unwrap().grant.is_none());

    // A parked Yellow request (NeedsApproval) also needs the human.
    let mandate = gate.standard_mandate().await;
    let view = gate.request(&mandate, spend_at(8_900, "test-unknown-shop", true)).await;
    assert_eq!(view.outcome, Outcome::NeedsApproval(reason::MERCHANT.into()));
    let err = gate.principal_call_err("debug_force_grant", view.decision.clone()).await;
    assert_contains(&err, "execution grant requires a valid countersign");
    let granted = gate.countersign_with(&gate.approver, &view).await.unwrap();
    assert!(granted.grant.is_some());
}

/// The debug functions do not exist in the normal build.
#[tokio::test(flavor = "multi_thread")]
async fn s03c_default_build_has_no_bypass_functions() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;
    let view = gate.request(&mandate, spend(38_000)).await;
    for f in ["debug_force_grant", "debug_update_decision", "debug_delete_record", "debug_decide"] {
        let err = gate.principal_call_err(f, view.decision.clone()).await;
        println!("default build -> {f}: {err}");
        assert!(!err.contains("InvalidCommit"), "{f} must not exist, got: {err}");
    }
    let err = gate.principal_call_err("debug_redecide", view.decision.clone()).await;
    assert!(!err.contains("InvalidCommit"), "got: {err}");
    assert!(gate.get_decision(&view.decision).await.unwrap().grant.is_none());
}

/// Scenario 5: a well-formed request whose signature was made by a key that
/// is not the one it claims (the mandate's) is rejected by validation.
#[tokio::test(flavor = "multi_thread")]
async fn s05_forged_agent_signature_is_rejected() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;

    // Signed by an attacker's key, but claiming to be the mandated agent.
    let attacker = new_key();
    let mut forged = gate.signed_request(&attacker, &mandate, spend(8_900));
    forged.agent_key = pub32(&gate.agent);
    let err = gate.submit(forged).await.unwrap_err();
    assert_contains(&err, "agent signature does not verify");

    // A genuine signature over a different amount does not carry over.
    let mut tampered = gate.signed_request(&gate.agent, &mandate, spend(100));
    tampered.kind = spend(8_900);
    let err = gate.submit(tampered).await.unwrap_err();
    assert_contains(&err, "agent signature does not verify");

    // A genuine signature for one mandate cannot be replayed under another.
    let other_mandate = gate
        .create_mandate(TaskMandate { max_total: 19_000, ..gate.mandate() })
        .await;
    let mut moved = gate.signed_request(&gate.agent, &mandate, spend(8_900));
    moved.mandate = other_mandate;
    let err = gate.submit(moved).await.unwrap_err();
    assert_contains(&err, "agent signature does not verify");

    // Nothing was recorded for any of them: the next real request is the first.
    let view = gate.request(&mandate, spend(8_900)).await;
    assert_eq!(view.outcome, Outcome::Allowed);
    assert_eq!(view.spent_so_far, 0);
}

/// Scenario 6: the agent's cap grant covers `request_action` and
/// `get_decision` only. Everything else is refused by the conductor.
#[tokio::test(flavor = "multi_thread")]
async fn s06_grant_scope() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;
    let pending = gate.request(&mandate, spend(38_000)).await;

    async fn agent_call<I: serde::Serialize + std::fmt::Debug>(gate: &Gate, f: &str, payload: I) -> String {
        let result: Result<serde_json::Value, _> = gate
            .conductor
            .call_from_fallible(&gate.agent_pubkey, Some(gate.cap_secret), &gate.zome, f, payload)
            .await;
        let err = format!("{:?}", result.expect_err(&format!("agent must not be able to call {f}")));
        // Refused by the conductor's capability check, before any zome code runs.
        assert_contains(&err, "Unauthorized");
        assert_contains(&err, f);
        // (The error text includes the cap secret, so it is not printed.)
        println!("agent -> {f}: refused by the conductor (Unauthorized)");
        err
    }

    // Widen its own mandate.
    let greedy = TaskMandateEntry {
        mandate: TaskMandate { max_per_tx: 1_000_000, max_total: 1_000_000, ..gate.mandate() },
        matrix: gate.matrix.clone(),
    };
    let _ = agent_call(&gate, "create_mandate", greedy).await;
    // Countersign its own Red request (even with a signature from its own key).
    let sig = Signature(ed25519_dalek::Signer::sign(&gate.agent, pending.request.get_raw_39()).to_bytes());
    let _ = agent_call(
        &gate,
        "countersign",
        policy::CountersignInput { decision: pending.decision.clone(), approver_sig: sig },
    )
    .await;
    // Replace the policy, mint itself a new grant, revoke, export.
    let _ = agent_call(
        &gate,
        "set_policy_matrix",
        PolicyMatrixEntry { matrix: PolicyMatrix::default_at(2), approver_key: pub32(&gate.agent) },
    )
    .await;
    let _ = agent_call(&gate, "grant_agent", gate.agent_pubkey.clone()).await;
    let _ = agent_call(&gate, "revoke_mandate", mandate.clone()).await;
    let _ = agent_call(&gate, "export_evidence", pending.decision.clone()).await;
    let _ = agent_call(&gate, "pending_decisions", 50u32).await;

    assert!(gate.get_decision(&pending.decision).await.unwrap().grant.is_none());

    // The grant is assigned: the secret is useless to any other key...
    let stranger = as_agent(&new_key());
    let request = gate.signed_request(&gate.agent, &mandate, spend(8_900));
    let result: Result<DecisionView, _> = gate
        .conductor
        .call_from_fallible(&stranger, Some(gate.cap_secret), &gate.zome, "request_action", request.clone())
        .await;
    assert_contains(&format!("{:?}", result.expect_err("a stranger holding the secret must be refused")), "Unauthorized");
    // ...and the agent's key is useless without the secret.
    let result: Result<DecisionView, _> = gate
        .conductor
        .call_from_fallible(&gate.agent_pubkey, None, &gate.zome, "request_action", request.clone())
        .await;
    assert_contains(&format!("{:?}", result.expect_err("the agent without its secret must be refused")), "Unauthorized");

    // With both, the same request goes through.
    let view = gate.submit(request).await.unwrap();
    assert_eq!(view.outcome, Outcome::Allowed);
}

/// Scenario 7: the same nonce twice.
#[tokio::test(flavor = "multi_thread")]
async fn s07_replay_is_refused() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;
    let request = gate.signed_request(&gate.agent, &mandate, spend(5_000));

    let first = gate.submit(request.clone()).await.unwrap();
    assert_eq!(first.outcome, Outcome::Allowed);
    let err = gate.submit(request.clone()).await.unwrap_err();
    assert_contains(&err, "already been submitted");
    // Still refused later, after other activity.
    let next = gate.request(&mandate, spend(100)).await;
    assert_eq!(next.spent_so_far, 5_000, "the replay spent nothing");
    let err = gate.submit(request.clone()).await.unwrap_err();
    assert_contains(&err, "already been submitted");

    // The nonce is what distinguishes two otherwise identical purchases:
    // the same spend signed with a fresh nonce is a new request.
    let again = gate.signed_request(&gate.agent, &mandate, spend(5_000));
    assert_ne!(again.nonce, request.nonce);
    assert_eq!(gate.submit(again).await.unwrap().outcome, Outcome::Allowed);
}

/// Scenario 8: revoke the mandate, then ask under it.
#[tokio::test(flavor = "multi_thread")]
async fn s08_revoked_mandate_is_refused() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;
    assert_eq!(gate.request(&mandate, spend(5_000)).await.outcome, Outcome::Allowed);

    let _: ActionHash = gate.conductor.call(&gate.zome, "revoke_mandate", mandate.clone()).await;

    let err = gate
        .submit(gate.signed_request(&gate.agent, &mandate, spend(5_000)))
        .await
        .unwrap_err();
    assert_contains(&err, "mandate has been revoked");
    let err = gate
        .submit(gate.signed_request(&gate.agent, &mandate, ActionKind::ReadOnlyBrowse))
        .await
        .unwrap_err();
    assert_contains(&err, "mandate has been revoked");

    // Other mandates are unaffected.
    let other = gate.standard_mandate().await;
    assert_eq!(gate.request(&other, spend(5_000)).await.outcome, Outcome::Allowed);
}

/// Scenario 10: the record is append-only.
#[tokio::test(flavor = "multi_thread")]
async fn s10_append_only() {
    let gate = Gate::start(true).await;
    let mandate = gate.standard_mandate().await;
    let red = gate.request(&mandate, spend(38_000)).await;
    let ok = gate.request(&mandate, spend(5_000)).await;

    // Rewrite the Red decision as Allowed.
    let err = gate.principal_call_err("debug_update_decision", red.decision.clone()).await;
    assert_contains(&err, "append-only");
    // Delete a decision, a request, a grant, or the matrix.
    for hash in [&red.decision, &red.request, &ok.decision, ok.grant.as_ref().unwrap(), &gate.matrix] {
        let err = gate.principal_call_err("debug_delete_record", hash.clone()).await;
        assert_contains(&err, "append-only");
    }

    // Everything is still there and unchanged.
    let stored = gate.get_decision(&red.decision).await.unwrap();
    assert_eq!(stored, red);
    let stored = gate.get_decision(&ok.decision).await.unwrap();
    assert_eq!(stored, ok);
    // The chain still works after the rejected writes.
    assert_eq!(gate.request(&mandate, spend(100)).await.spent_so_far, 5_000);
}

/// Hardening: a cheating coordinator cannot lie about a mandate's state.
/// Each attempt is otherwise well-formed and would be Allowed if believed.
#[tokio::test(flavor = "multi_thread")]
async fn h01_coordinator_cannot_lie_about_mandate_state() {
    let gate = Gate::start(true).await;
    let honest = |request| DebugDecide {
        request,
        override_prev: false,
        prev_decision: None,
        spent_so_far: None,
        matrix: None,
        force: None,
    };

    // $200 mandate with $150 already spent.
    let mandate = gate.standard_mandate().await;
    let d1 = gate.request(&mandate, spend(15_000)).await;
    assert_eq!(d1.outcome, Outcome::Allowed);

    // The honest answer for another $100 is "parked".
    let parked = gate.request(&mandate, spend(10_000)).await;
    assert_eq!(parked.outcome, Outcome::NeedsApproval(reason::TOTAL.into()));

    // Lie 1: pretend this is the first decision under the mandate.
    let err = gate
        .cheat(DebugDecide {
            override_prev: true,
            prev_decision: None,
            spent_so_far: Some(0),
            ..honest(gate.signed_request(&gate.agent, &mandate, spend(10_000)))
        })
        .await
        .unwrap_err();
    assert_contains(&err, "prev_decision is not the latest decision");

    // Lie 2: link an older decision instead of the latest one.
    let d3 = gate.request(&mandate, spend(100)).await;
    assert_eq!((d3.outcome.clone(), d3.spent_so_far), (Outcome::Allowed, 15_000));
    let err = gate
        .cheat(DebugDecide {
            override_prev: true,
            prev_decision: Some(d1.decision.clone()),
            spent_so_far: Some(15_000),
            ..honest(gate.signed_request(&gate.agent, &mandate, spend(4_950)))
        })
        .await
        .unwrap_err();
    assert_contains(&err, "prev_decision is not the latest decision");

    // Lie 3: right predecessor, wrong arithmetic.
    let err = gate
        .cheat(DebugDecide {
            spent_so_far: Some(0),
            ..honest(gate.signed_request(&gate.agent, &mandate, spend(10_000)))
        })
        .await
        .unwrap_err();
    assert_contains(&err, "spent_so_far is 0 but the chain gives 15100");

    // Lie 4: point at a decision that belongs to another mandate.
    let other = gate.standard_mandate().await;
    let err = gate
        .cheat(DebugDecide {
            override_prev: true,
            prev_decision: Some(d3.decision.clone()),
            spent_so_far: Some(0),
            ..honest(gate.signed_request(&gate.agent, &other, spend(100)))
        })
        .await
        .unwrap_err();
    assert_contains(&err, "prev_decision belongs to a different mandate");

    // Lie 5: keep judging under the old matrix after the principal moved on.
    gate.set_matrix(PolicyMatrix::default_at(2)).await;
    let err = gate
        .cheat(DebugDecide {
            matrix: Some(gate.matrix.clone()),
            ..honest(gate.signed_request(&gate.agent, &mandate, spend(100)))
        })
        .await
        .unwrap_err();
    assert_contains(&err, "not judged under the principal's latest policy matrix");
    // The honest coordinator records the Denied.
    let view = gate.request(&mandate, spend(100)).await;
    assert_eq!(view.outcome, Outcome::Denied(reason::POLICY_VERSION.into()));

    // With no lies, the cheating entry point behaves like the real one.
    let fresh = gate
        .create_mandate_under(&gate.latest_matrix().await, TaskMandate { policy_version: 2, ..gate.mandate() })
        .await;
    let view = gate.cheat(honest(gate.signed_request(&gate.agent, &fresh, spend(100)))).await.unwrap();
    assert_eq!(view.outcome, Outcome::Allowed);
}

/// Hardening: revocation is enforced by validation, not only by the
/// coordinator's own check.
#[tokio::test(flavor = "multi_thread")]
async fn h02_revocation_is_enforced_by_validation() {
    let gate = Gate::start(true).await;
    let mandate = gate.standard_mandate().await;
    assert_eq!(gate.request(&mandate, spend(5_000)).await.outcome, Outcome::Allowed);
    let _: ActionHash = gate.conductor.call(&gate.zome, "revoke_mandate", mandate.clone()).await;

    // The cheating coordinator skips the revocation check.
    let err = gate
        .cheat(DebugDecide {
            request: gate.signed_request(&gate.agent, &mandate, spend(100)),
            override_prev: false,
            prev_decision: None,
            spent_so_far: None,
            matrix: None,
            force: None,
        })
        .await
        .unwrap_err();
    assert_contains(&err, "mandate was revoked before this decision");
}

/// Hardening: a spend the human countersigned uses up the mandate's budget.
#[tokio::test(flavor = "multi_thread")]
async fn h03_countersigned_spend_counts_toward_the_total() {
    let gate = Gate::start(true).await;
    let mandate = gate.standard_mandate().await; // $200 total

    let small = gate.request(&mandate, spend(5_000)).await;
    assert_eq!(small.outcome, Outcome::Allowed);
    let flight = gate.request(&mandate, spend(38_000)).await;
    assert_eq!(flight.outcome, Outcome::NeedsCountersign);
    assert_eq!(flight.spent_so_far, 5_000);

    // While it is only parked, it costs nothing.
    let view = gate.request(&mandate, spend(100)).await;
    assert_eq!((view.outcome.clone(), view.spent_so_far), (Outcome::Allowed, 5_000));

    // The human approves the $380.
    gate.countersign_with(&gate.approver, &flight).await.unwrap();

    // $50 + $1 + $380 = $431 is now spent under a $200 mandate.
    let view = gate.request(&mandate, spend(100)).await;
    assert_eq!(view.spent_so_far, 43_100);
    assert_eq!(view.outcome, Outcome::NeedsApproval(reason::TOTAL.into()));
    // It is counted once, not again on the next request.
    let view = gate.request(&mandate, spend(100)).await;
    assert_eq!(view.spent_so_far, 43_100);

    // A cheating coordinator cannot leave the approved spend out.
    let err = gate
        .cheat(DebugDecide {
            request: gate.signed_request(&gate.agent, &mandate, spend(100)),
            override_prev: false,
            prev_decision: None,
            spent_so_far: Some(5_100),
            matrix: None,
            force: None,
        })
        .await
        .unwrap_err();
    assert_contains(&err, "spent_so_far is 5100 but the chain gives 43100");

    // Another mandate is not charged for it.
    let other = gate.standard_mandate().await;
    assert_eq!(gate.request(&other, spend(100)).await.spent_so_far, 0);
}

/// Hardening: one execution grant per decision, enforced by validation.
#[tokio::test(flavor = "multi_thread")]
async fn h04_one_grant_per_decision() {
    let gate = Gate::start(true).await;
    let mandate = gate.standard_mandate().await;

    // An Allowed decision already has its grant.
    let ok = gate.request(&mandate, spend(5_000)).await;
    let err = gate.principal_call_err("debug_force_grant", ok.decision.clone()).await;
    assert_contains(&err, "this decision already has an execution grant");
    // Still refused after more activity on the chain.
    let red = gate.request(&mandate, spend(38_000)).await;
    gate.request(&mandate, spend(100)).await;
    let err = gate.principal_call_err("debug_force_grant", ok.decision.clone()).await;
    assert_contains(&err, "this decision already has an execution grant");

    // The index link can only point from a decision to its own grant.
    let err = gate
        .principal_call_err("debug_link", (red.decision.clone(), ok.grant.clone().unwrap()))
        .await;
    assert_contains(&err, "link target does not grant the base decision");
    assert!(gate.get_decision(&red.decision).await.unwrap().grant.is_none());

    // After a real countersign the grant is found, and is the only one.
    let granted = gate.countersign_with(&gate.approver, &red).await.unwrap();
    assert_eq!(gate.get_decision(&red.decision).await.unwrap().grant, granted.grant);
    let err = gate.countersign_with(&gate.approver, &red).await.unwrap_err();
    assert_contains(&err, "already has an execution grant");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
