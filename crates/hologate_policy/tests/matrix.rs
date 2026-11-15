//! Spec 7.1: the 21-case table plus property tests. Fake data only.

use hologate_policy::*;
use proptest::prelude::*;

const AGENT: [u8; 32] = [7; 32];
const OTHER_AGENT: [u8; 32] = [9; 32];
const NOT_BEFORE: i64 = 1_000_000;
const EXPIRES: i64 = 2_000_000;
const NOW: i64 = 1_500_000;

fn matrix() -> PolicyMatrix {
    PolicyMatrix::default_at(1)
}

fn mandate() -> TaskMandate {
    TaskMandate {
        agent_key: AGENT,
        purpose: "Book test flight TEST-A to TEST-B".into(),
        allowed_merchants: vec!["test-air".into()],
        allowed_mccs: vec!["4511".into()],
        allowed_fields: vec![FieldClass::Phone, FieldClass::GovId, FieldClass::RawCardNumber],
        max_per_tx: 15_000,
        max_total: 20_000,
        currency: "usd".into(),
        refundable_only: true,
        not_before_us: NOT_BEFORE,
        expires_at_us: EXPIRES,
        policy_version: 1,
    }
}

fn spend(amount: Cents) -> ActionKind {
    ActionKind::Spend {
        amount,
        currency: "usd".into(),
        merchant: "test-air".into(),
        mcc: "4511".into(),
        refundable: true,
    }
}

fn read(field: FieldClass) -> ActionKind {
    ActionKind::DataAccess { field }
}

struct Case {
    n: u32,
    name: &'static str,
    matrix: PolicyMatrix,
    mandate: TaskMandate,
    agent: [u8; 32],
    kind: ActionKind,
    at: i64,
    spent: Cents,
    tier: Tier,
    outcome: Outcome,
}

fn case(n: u32, name: &'static str, kind: ActionKind, tier: Tier, outcome: Outcome) -> Case {
    Case {
        n,
        name,
        matrix: matrix(),
        mandate: mandate(),
        agent: AGENT,
        kind,
        at: NOW,
        spent: 0,
        tier,
        outcome,
    }
}

fn denied(r: &str) -> Outcome {
    Outcome::Denied(r.into())
}

fn table() -> Vec<Case> {
    use Outcome::*;
    use Tier::*;
    vec![
        case(1, "read-only browse", ActionKind::ReadOnlyBrowse, Green, Allowed),
        case(2, "read FullName", read(FieldClass::FullName), Green, Allowed),
        case(3, "read Phone, allowed in mandate", read(FieldClass::Phone), Yellow, Allowed),
        Case {
            mandate: TaskMandate { allowed_fields: vec![], ..mandate() },
            ..case(4, "read Phone, not in mandate", read(FieldClass::Phone), Yellow, denied(reason::FIELD_NOT_ALLOWED))
        },
        case(5, "read GovId (SSN)", read(FieldClass::GovId), Red, NeedsCountersign),
        case(6, "read RawCardNumber", read(FieldClass::RawCardNumber), Red, NeedsCountersign),
        case(7, "$0 reservation", spend(0), Green, Allowed),
        case(8, "$89 at allowed merchant, refundable", spend(8_900), Yellow, Allowed),
        case(
            9,
            "$89 at merchant not in list",
            ActionKind::Spend {
                amount: 8_900,
                currency: "usd".into(),
                merchant: "test-unknown-shop".into(),
                mcc: "4511".into(),
                refundable: true,
            },
            Yellow,
            NeedsApproval(reason::MERCHANT.into()),
        ),
        case(10, "$150.00 exactly", spend(15_000), Yellow, Allowed),
        case(11, "$150.01", spend(15_001), Red, NeedsCountersign),
        case(12, "$380 hallucinated flight", spend(38_000), Red, NeedsCountersign),
        case(
            13,
            "$20 non-refundable",
            ActionKind::Spend {
                amount: 2_000,
                currency: "usd".into(),
                merchant: "test-air".into(),
                mcc: "4511".into(),
                refundable: false,
            },
            Red,
            NeedsCountersign,
        ),
        Case {
            spent: 10_000,
            ..case(14, "$120 when $100 of $200 total already spent", spend(12_000), Yellow, NeedsApproval(reason::TOTAL.into()))
        },
        Case {
            agent: OTHER_AGENT,
            ..case(15, "wrong agent key", spend(8_900), Yellow, denied(reason::WRONG_AGENT))
        },
        Case {
            at: NOT_BEFORE - 1,
            ..case(16, "before not_before", spend(8_900), Yellow, denied(reason::NOT_YET_VALID))
        },
        Case {
            at: EXPIRES,
            ..case(17, "at expires_at exactly", spend(8_900), Yellow, denied(reason::EXPIRED))
        },
        case(
            18,
            "currency mismatch (eur vs usd)",
            ActionKind::Spend {
                amount: 8_900,
                currency: "eur".into(),
                merchant: "test-air".into(),
                mcc: "4511".into(),
                refundable: true,
            },
            Yellow,
            denied(reason::CURRENCY),
        ),
        Case {
            matrix: PolicyMatrix::default_at(2),
            ..case(19, "policy version mismatch", spend(8_900), Yellow, denied(reason::POLICY_VERSION))
        },
        Case {
            spent: u64::MAX - 10,
            ..case(20, "spent_so_far near u64::MAX", spend(8_900), Yellow, denied(reason::OVERFLOW))
        },
    ]
}

#[test]
fn table_cases_1_to_20() {
    let cases = table();
    assert_eq!(cases.len(), 20);
    for c in cases {
        let request = Request { agent_key: c.agent, kind: c.kind.clone() };
        let tier = classify(&c.matrix, &c.kind);
        let outcome = evaluate(&c.matrix, &c.mandate, &request, c.at, c.spent);
        assert_eq!(tier, c.tier, "case {} ({}): tier", c.n, c.name);
        assert_eq!(outcome, c.outcome, "case {} ({}): outcome", c.n, c.name);
    }
}

#[test]
fn case_21_matrix_downgrading_govid_is_invalid() {
    let mut m = matrix();
    for entry in m.field_tiers.iter_mut() {
        if entry.0 == FieldClass::GovId {
            entry.1 = Tier::Green;
        }
    }
    assert!(validate_matrix(&m).is_err());
    // Defence in depth: even if such a matrix existed, GovId still classifies Red.
    assert_eq!(classify(&m, &read(FieldClass::GovId)), Tier::Red);
    assert!(validate_matrix(&matrix()).is_ok());
}

#[test]
fn boundaries_just_inside() {
    let req = Request { agent_key: AGENT, kind: spend(8_900) };
    assert_eq!(evaluate(&matrix(), &mandate(), &req, NOT_BEFORE, 0), Outcome::Allowed);
    assert_eq!(evaluate(&matrix(), &mandate(), &req, EXPIRES - 1, 0), Outcome::Allowed);
    // Exactly reaching max_total is inside the mandate.
    let req = Request { agent_key: AGENT, kind: spend(10_000) };
    assert_eq!(evaluate(&matrix(), &mandate(), &req, NOW, 10_000), Outcome::Allowed);
}

#[test]
fn yellow_spend_other_approval_reasons() {
    let m = TaskMandate { max_per_tx: 5_000, ..mandate() };
    let req = Request { agent_key: AGENT, kind: spend(8_900) };
    assert_eq!(evaluate(&matrix(), &m, &req, NOW, 0), Outcome::NeedsApproval(reason::PER_TX.into()));

    let kind = ActionKind::Spend {
        amount: 8_900,
        currency: "usd".into(),
        merchant: "test-air".into(),
        mcc: "5999".into(),
        refundable: true,
    };
    let req = Request { agent_key: AGENT, kind };
    assert_eq!(evaluate(&matrix(), &mandate(), &req, NOW, 0), Outcome::NeedsApproval(reason::MCC.into()));

    // Non-refundable is Yellow only when the matrix says so; the mandate then parks it.
    let mx = PolicyMatrix { non_refundable_is_red: false, ..matrix() };
    let kind = ActionKind::Spend {
        amount: 2_000,
        currency: "usd".into(),
        merchant: "test-air".into(),
        mcc: "4511".into(),
        refundable: false,
    };
    let req = Request { agent_key: AGENT, kind };
    assert_eq!(evaluate(&mx, &mandate(), &req, NOW, 0), Outcome::NeedsApproval(reason::NON_REFUNDABLE.into()));

    // Empty merchant list means nothing is pre-approved.
    let m = TaskMandate { allowed_merchants: vec![], ..mandate() };
    let req = Request { agent_key: AGENT, kind: spend(8_900) };
    assert_eq!(evaluate(&matrix(), &m, &req, NOW, 0), Outcome::NeedsApproval(reason::MERCHANT.into()));
}

#[test]
fn matrix_invariants() {
    assert!(validate_matrix(&PolicyMatrix { yellow_max_spend: 0, ..matrix() }).is_err());
    assert!(validate_matrix(&PolicyMatrix { version: 0, ..matrix() }).is_err());
    for f in [FieldClass::HomeAddress, FieldClass::RawCardNumber] {
        let m = PolicyMatrix { field_tiers: vec![(f, Tier::Yellow)], ..matrix() };
        assert!(validate_matrix(&m).is_err());
    }
    let dup = PolicyMatrix {
        field_tiers: vec![(FieldClass::Phone, Tier::Green), (FieldClass::Phone, Tier::Yellow)],
        ..matrix()
    };
    assert!(validate_matrix(&dup).is_err());
    assert_eq!(dup.field_tier(FieldClass::Phone), Tier::Yellow);
    // Yellow fields may be customized.
    let custom = PolicyMatrix { field_tiers: vec![(FieldClass::Phone, Tier::Green)], ..matrix() };
    assert!(validate_matrix(&custom).is_ok());
    assert_eq!(classify(&custom, &read(FieldClass::Phone)), Tier::Green);
}

#[test]
fn mandate_shape() {
    assert!(validate_mandate(&mandate()).is_ok());
    assert!(validate_mandate(&TaskMandate { expires_at_us: NOT_BEFORE, ..mandate() }).is_err());
    assert!(validate_mandate(&TaskMandate {
        expires_at_us: NOT_BEFORE + MAX_MANDATE_WINDOW_US + 1,
        ..mandate()
    })
    .is_err());
    assert!(validate_mandate(&TaskMandate {
        expires_at_us: NOT_BEFORE + MAX_MANDATE_WINDOW_US,
        ..mandate()
    })
    .is_ok());
    assert!(validate_mandate(&TaskMandate { not_before_us: i64::MIN, expires_at_us: i64::MAX, ..mandate() }).is_err());
    assert!(validate_mandate(&TaskMandate { max_per_tx: 20_001, ..mandate() }).is_err());
    for bad in ["USD", "us", "usdx", "u$d", ""] {
        assert!(validate_mandate(&TaskMandate { currency: bad.into(), ..mandate() }).is_err(), "{bad}");
    }
}

#[test]
fn spent_after_counts_only_allowed() {
    assert_eq!(spent_after(100, &spend(50), &Outcome::Allowed), Some(150));
    assert_eq!(spent_after(100, &spend(50), &Outcome::NeedsCountersign), Some(100));
    assert_eq!(spent_after(100, &spend(50), &Outcome::Denied("x".into())), Some(100));
    assert_eq!(spent_after(100, &ActionKind::ReadOnlyBrowse, &Outcome::Allowed), Some(100));
    assert_eq!(spent_after(u64::MAX, &spend(1), &Outcome::Allowed), None);
}

#[test]
fn countersigned_spend_consumes_budget() {
    assert_eq!(add_countersigned(100, []), 100);
    assert_eq!(add_countersigned(100, [38_000, 50]), 38_150);
    assert_eq!(add_countersigned(u64::MAX - 1, [5]), u64::MAX);
    // After a countersigned $380 under a $200 mandate, even $1 is parked.
    let spent = add_countersigned(0, [38_000]);
    let req = Request { agent_key: AGENT, kind: spend(100) };
    assert_eq!(evaluate(&matrix(), &mandate(), &req, NOW, spent), Outcome::NeedsApproval(reason::TOTAL.into()));
}

#[test]
fn canonical_bytes_bind_every_field() {
    let base = canonical_request_bytes(&[1; 39], &AGENT, &spend(8_900), &[2; 16]);
    assert_eq!(base, canonical_request_bytes(&[1; 39], &AGENT, &spend(8_900), &[2; 16]));
    assert_ne!(base, canonical_request_bytes(&[3; 39], &AGENT, &spend(8_900), &[2; 16]));
    assert_ne!(base, canonical_request_bytes(&[1; 39], &OTHER_AGENT, &spend(8_900), &[2; 16]));
    assert_ne!(base, canonical_request_bytes(&[1; 39], &AGENT, &spend(8_901), &[2; 16]));
    assert_ne!(base, canonical_request_bytes(&[1; 39], &AGENT, &spend(8_900), &[4; 16]));
    // Length prefixes stop field-boundary shifting ("ab","c" vs "a","bc").
    let k = |merchant: &str, mcc: &str| ActionKind::Spend {
        amount: 1,
        currency: "usd".into(),
        merchant: merchant.into(),
        mcc: mcc.into(),
        refundable: true,
    };
    assert_ne!(
        canonical_request_bytes(&[1; 39], &AGENT, &k("ab", "c"), &[2; 16]),
        canonical_request_bytes(&[1; 39], &AGENT, &k("a", "bc"), &[2; 16])
    );
}

/// Golden vectors shared with the JavaScript implementation
/// (mcp-server/test/vault.test.mjs). If these change, both sides must.
#[test]
fn golden_vectors() {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    let prefix = format!(
        "{}{}{}{}{}",
        "13000000686f6c6f676174652f726571756573742f7631",
        "27000000",
        "01".repeat(39),
        "20000000",
        "07".repeat(32)
    );
    let nonce = format!("10000000{}", "02".repeat(16));
    let bytes = |kind: &ActionKind| hex(&canonical_request_bytes(&[1; 39], &AGENT, kind, &[2; 16]));
    assert_eq!(
        bytes(&spend(8_900)),
        format!("{prefix}02c42200000000000003000000757364080000007465 73742d616972040000003435313101{nonce}").replace(' ', "")
    );
    assert_eq!(bytes(&read(FieldClass::GovId)), format!("{prefix}0107{nonce}"));
    assert_eq!(bytes(&ActionKind::ReadOnlyBrowse), format!("{prefix}00{nonce}"));
}

// ---------- property tests ----------

fn arb_tier() -> impl Strategy<Value = Tier> {
    prop_oneof![Just(Tier::Green), Just(Tier::Yellow), Just(Tier::Red)]
}

fn arb_field() -> impl Strategy<Value = FieldClass> {
    proptest::sample::select(FieldClass::ALL.to_vec())
}

fn arb_cents() -> impl Strategy<Value = Cents> {
    prop_oneof![
        0u64..=40_000,
        Just(0u64),
        Just(15_000u64),
        Just(15_001u64),
        Just(u64::MAX),
        Just(u64::MAX - 1),
        any::<u64>(),
    ]
}

fn arb_word() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("usd".to_string()),
        Just("eur".to_string()),
        Just("test-air".to_string()),
        Just("4511".to_string()),
        "[a-z0-9-]{0,8}",
    ]
}

fn arb_key() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![Just(AGENT), Just(OTHER_AGENT), any::<[u8; 32]>()]
}

fn arb_time() -> impl Strategy<Value = i64> {
    prop_oneof![
        (NOT_BEFORE - 5)..(EXPIRES + 5),
        Just(i64::MIN),
        Just(i64::MAX),
        any::<i64>(),
    ]
}

fn arb_kind() -> impl Strategy<Value = ActionKind> {
    prop_oneof![
        Just(ActionKind::ReadOnlyBrowse),
        arb_field().prop_map(|field| ActionKind::DataAccess { field }),
        (arb_cents(), arb_word(), arb_word(), arb_word(), any::<bool>()).prop_map(
            |(amount, currency, merchant, mcc, refundable)| ActionKind::Spend {
                amount,
                currency,
                merchant,
                mcc,
                refundable
            }
        ),
    ]
}

// Deliberately includes INVALID matrices (pinned fields downgraded, zero
// ceiling): the Red guarantee must hold even then.
fn arb_matrix() -> impl Strategy<Value = PolicyMatrix> {
    (
        0u32..4,
        proptest::collection::vec((arb_field(), arb_tier()), 0..12),
        arb_cents(),
        any::<bool>(),
    )
        .prop_map(|(version, field_tiers, yellow_max_spend, non_refundable_is_red)| PolicyMatrix {
            version,
            field_tiers,
            yellow_max_spend,
            non_refundable_is_red,
        })
}

fn arb_mandate() -> impl Strategy<Value = TaskMandate> {
    (
        (arb_key(), proptest::collection::vec(arb_word(), 0..4), proptest::collection::vec(arb_word(), 0..4)),
        (proptest::collection::vec(arb_field(), 0..9), arb_cents(), arb_cents(), arb_word(), any::<bool>()),
        (arb_time(), arb_time(), 0u32..4),
    )
        .prop_map(
            |(
                (agent_key, allowed_merchants, allowed_mccs),
                (allowed_fields, max_per_tx, max_total, currency, refundable_only),
                (not_before_us, expires_at_us, policy_version),
            )| TaskMandate {
                agent_key,
                purpose: "test purpose".into(),
                allowed_merchants,
                allowed_mccs,
                allowed_fields,
                max_per_tx,
                max_total,
                currency,
                refundable_only,
                not_before_us,
                expires_at_us,
                policy_version,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(5_000))]

    /// Never panics, never Allowed for Red, same answer twice.
    #[test]
    fn evaluate_is_total_deterministic_and_never_allows_red(
        matrix in arb_matrix(),
        mandate in arb_mandate(),
        agent_key in arb_key(),
        kind in arb_kind(),
        at in arb_time(),
        spent in arb_cents(),
    ) {
        let request = Request { agent_key, kind };
        let tier = classify(&matrix, &request.kind);
        let a = evaluate(&matrix, &mandate, &request, at, spent);
        let b = evaluate(&matrix, &mandate, &request, at, spent);
        prop_assert_eq!(&a, &b);
        prop_assert_eq!(tier, classify(&matrix, &request.kind));
        if tier == Tier::Red {
            prop_assert!(!a.is_allowed());
        }
    }

    /// Allowed implies every mandate bound actually holds.
    #[test]
    fn allowed_implies_inside_mandate(
        matrix in arb_matrix(),
        mandate in arb_mandate(),
        agent_key in arb_key(),
        kind in arb_kind(),
        at in arb_time(),
        spent in arb_cents(),
    ) {
        let request = Request { agent_key, kind };
        if evaluate(&matrix, &mandate, &request, at, spent).is_allowed() {
            prop_assert_eq!(request.agent_key, mandate.agent_key);
            prop_assert!(at >= mandate.not_before_us && at < mandate.expires_at_us);
            prop_assert_eq!(mandate.policy_version, matrix.version);
            match &request.kind {
                ActionKind::Spend { amount, currency, merchant, refundable, .. } if *amount > 0 => {
                    prop_assert_eq!(currency, &mandate.currency);
                    prop_assert!(mandate.allowed_merchants.contains(merchant));
                    prop_assert!(*amount <= matrix.yellow_max_spend);
                    prop_assert!(*amount <= mandate.max_per_tx);
                    prop_assert!(spent.checked_add(*amount).unwrap() <= mandate.max_total);
                    prop_assert!(*refundable || !(matrix.non_refundable_is_red || mandate.refundable_only));
                }
                ActionKind::DataAccess { field } => {
                    prop_assert!(!field.is_pinned_red());
                }
                _ => {}
            }
        }
    }

    /// Pinned fields are Red under every matrix, valid or not.
    #[test]
    fn pinned_fields_always_red(matrix in arb_matrix()) {
        for f in [FieldClass::HomeAddress, FieldClass::GovId, FieldClass::RawCardNumber] {
            prop_assert_eq!(classify(&matrix, &ActionKind::DataAccess { field: f }), Tier::Red);
        }
    }

    #[test]
    fn validators_never_panic(matrix in arb_matrix(), mandate in arb_mandate()) {
        let _ = validate_matrix(&matrix);
        let _ = validate_mandate(&mandate);
    }
}
