//! HoloGate policy: pure, deterministic classification and evaluation.
//!
//! The same code runs in the coordinator zome (to decide and log) and in the
//! integrity zome (to enforce). It must stay free of clocks, randomness, I/O
//! and floating point so that every validator reaches the same answer.

use serde::{Deserialize, Serialize};

/// Money is always integer minor units (cents).
pub type Cents = u64;

/// Longest validity window a mandate may have: 30 days, in microseconds.
pub const MAX_MANDATE_WINDOW_US: i64 = 30 * 24 * 60 * 60 * 1_000_000;

/// Default Yellow ceiling: $150.00.
pub const DEFAULT_YELLOW_MAX_SPEND: Cents = 15_000;

/// Domain separation tag for the bytes an AI agent signs.
pub const REQUEST_SIG_DOMAIN: &[u8] = b"hologate/request/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    Green,
    Yellow,
    Red,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FieldClass {
    // default Green
    FullName,
    AliasEmail,
    LoyaltyId,
    // default Yellow
    PrimaryEmail,
    Phone,
    DateOfBirth,
    // always Red
    HomeAddress,
    /// SSN, passport and similar.
    GovId,
    RawCardNumber,
}

impl FieldClass {
    pub const ALL: [FieldClass; 9] = [
        FieldClass::FullName,
        FieldClass::AliasEmail,
        FieldClass::LoyaltyId,
        FieldClass::PrimaryEmail,
        FieldClass::Phone,
        FieldClass::DateOfBirth,
        FieldClass::HomeAddress,
        FieldClass::GovId,
        FieldClass::RawCardNumber,
    ];

    /// Fields that can never be anything but Red.
    pub fn is_pinned_red(self) -> bool {
        matches!(
            self,
            FieldClass::HomeAddress | FieldClass::GovId | FieldClass::RawCardNumber
        )
    }

    pub fn default_tier(self) -> Tier {
        match self {
            FieldClass::FullName | FieldClass::AliasEmail | FieldClass::LoyaltyId => Tier::Green,
            FieldClass::PrimaryEmail | FieldClass::Phone | FieldClass::DateOfBirth => Tier::Yellow,
            FieldClass::HomeAddress | FieldClass::GovId | FieldClass::RawCardNumber => Tier::Red,
        }
    }

    fn tag(self) -> u8 {
        match self {
            FieldClass::FullName => 0,
            FieldClass::AliasEmail => 1,
            FieldClass::LoyaltyId => 2,
            FieldClass::PrimaryEmail => 3,
            FieldClass::Phone => 4,
            FieldClass::DateOfBirth => 5,
            FieldClass::HomeAddress => 6,
            FieldClass::GovId => 7,
            FieldClass::RawCardNumber => 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionKind {
    ReadOnlyBrowse,
    DataAccess {
        field: FieldClass,
    },
    Spend {
        amount: Cents,
        currency: String,
        merchant: String,
        mcc: String,
        refundable: bool,
    },
}

impl ActionKind {
    /// The amount that counts toward cumulative spend, 0 for non-spend kinds.
    pub fn spend_amount(&self) -> Cents {
        match self {
            ActionKind::Spend { amount, .. } => *amount,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMatrix {
    pub version: u32,
    /// User-customizable overrides. Fields not listed use their default tier.
    pub field_tiers: Vec<(FieldClass, Tier)>,
    pub yellow_max_spend: Cents,
    pub non_refundable_is_red: bool,
}

impl PolicyMatrix {
    /// The default matrix at a given version.
    pub fn default_at(version: u32) -> Self {
        PolicyMatrix {
            version,
            field_tiers: FieldClass::ALL
                .iter()
                .map(|f| (*f, f.default_tier()))
                .collect(),
            yellow_max_spend: DEFAULT_YELLOW_MAX_SPEND,
            non_refundable_is_red: true,
        }
    }

    /// Tier of a field under this matrix.
    ///
    /// Pinned-Red fields are Red no matter what the matrix says, so even a
    /// matrix that slipped past validation cannot downgrade them. If a field
    /// is listed more than once the most restrictive tier wins.
    pub fn field_tier(&self, field: FieldClass) -> Tier {
        if field.is_pinned_red() {
            return Tier::Red;
        }
        self.field_tiers
            .iter()
            .filter(|(f, _)| *f == field)
            .map(|(_, t)| *t)
            .max()
            .unwrap_or_else(|| field.default_tier())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskMandate {
    /// AI agent's ed25519 public key.
    pub agent_key: [u8; 32],
    /// Human text, e.g. "Book KC->Madrid flight".
    pub purpose: String,
    /// Empty = no merchant is pre-approved for Spend.
    pub allowed_merchants: Vec<String>,
    /// Empty = any MCC (the merchant list still applies).
    pub allowed_mccs: Vec<String>,
    pub allowed_fields: Vec<FieldClass>,
    pub max_per_tx: Cents,
    pub max_total: Cents,
    /// Lowercase 3-letter code, e.g. "usd".
    pub currency: String,
    pub refundable_only: bool,
    /// Microseconds since epoch, inclusive.
    pub not_before_us: i64,
    /// Microseconds since epoch, exclusive.
    pub expires_at_us: i64,
    pub policy_version: u32,
}

/// What the agent is asking for, and which key it claims to be.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub agent_key: [u8; 32],
    pub kind: ActionKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Green, or Yellow inside the mandate.
    Allowed,
    /// Yellow outside the mandate: one-tap human approval.
    NeedsApproval(String),
    /// Red: human countersignature required.
    NeedsCountersign,
    /// Hard refusal, never executable.
    Denied(String),
}

impl Outcome {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Outcome::Allowed)
    }
    pub fn is_denied(&self) -> bool {
        matches!(self, Outcome::Denied(_))
    }
    /// True when a human countersignature can turn this into an execution grant.
    pub fn is_pending_human(&self) -> bool {
        matches!(self, Outcome::NeedsApproval(_) | Outcome::NeedsCountersign)
    }
}

/// Stable reason strings. Tests and the integrity zome compare outcomes for
/// equality, so these must not vary between runs.
pub mod reason {
    pub const WRONG_AGENT: &str = "agent key does not match mandate";
    pub const NOT_YET_VALID: &str = "mandate not yet valid";
    pub const EXPIRED: &str = "mandate expired";
    pub const POLICY_VERSION: &str = "mandate policy version does not match matrix";
    pub const CURRENCY: &str = "spend currency differs from mandate currency";
    pub const OVERFLOW: &str = "cumulative spend overflow";
    pub const FIELD_NOT_ALLOWED: &str = "field not allowed by mandate";

    pub const MERCHANT: &str = "merchant not in mandate";
    pub const MCC: &str = "merchant category not in mandate";
    pub const PER_TX: &str = "amount exceeds per-transaction limit";
    pub const TOTAL: &str = "amount exceeds remaining mandate total";
    pub const NON_REFUNDABLE: &str = "mandate allows refundable purchases only";
}

/// Deterministic tier of an action under a matrix (spec 4.2).
pub fn classify(matrix: &PolicyMatrix, kind: &ActionKind) -> Tier {
    match kind {
        ActionKind::ReadOnlyBrowse => Tier::Green,
        ActionKind::DataAccess { field } => matrix.field_tier(*field),
        ActionKind::Spend {
            amount, refundable, ..
        } => {
            if *amount == 0 {
                Tier::Green
            } else if !*refundable && matrix.non_refundable_is_red {
                Tier::Red
            } else if *amount <= matrix.yellow_max_spend {
                Tier::Yellow
            } else {
                Tier::Red
            }
        }
    }
}

/// Deterministic outcome of a request (spec 4.3).
///
/// `at_us` is "now" in microseconds and must come from the caller (in
/// validation: the action's own timestamp). `spent_so_far` is the cumulative
/// amount already allowed under this mandate.
pub fn evaluate(
    matrix: &PolicyMatrix,
    mandate: &TaskMandate,
    request: &Request,
    at_us: i64,
    spent_so_far: Cents,
) -> Outcome {
    let tier = classify(matrix, &request.kind);

    // Hard denials, in spec order. First failure wins.
    if request.agent_key != mandate.agent_key {
        return Outcome::Denied(reason::WRONG_AGENT.into());
    }
    if at_us < mandate.not_before_us {
        return Outcome::Denied(reason::NOT_YET_VALID.into());
    }
    if at_us >= mandate.expires_at_us {
        return Outcome::Denied(reason::EXPIRED.into());
    }
    if mandate.policy_version != matrix.version {
        return Outcome::Denied(reason::POLICY_VERSION.into());
    }
    let mut new_total: Cents = spent_so_far;
    if let ActionKind::Spend {
        amount, currency, ..
    } = &request.kind
    {
        if *currency != mandate.currency {
            return Outcome::Denied(reason::CURRENCY.into());
        }
        match spent_so_far.checked_add(*amount) {
            Some(t) => new_total = t,
            None => return Outcome::Denied(reason::OVERFLOW.into()),
        }
    }
    if let ActionKind::DataAccess { field } = &request.kind {
        if tier != Tier::Green && !mandate.allowed_fields.contains(field) {
            return Outcome::Denied(reason::FIELD_NOT_ALLOWED.into());
        }
    }

    match tier {
        Tier::Green => Outcome::Allowed,
        Tier::Red => Outcome::NeedsCountersign,
        Tier::Yellow => match &request.kind {
            ActionKind::Spend {
                amount,
                merchant,
                mcc,
                refundable,
                ..
            } => {
                if !mandate.allowed_merchants.contains(merchant) {
                    Outcome::NeedsApproval(reason::MERCHANT.into())
                } else if !mandate.allowed_mccs.is_empty() && !mandate.allowed_mccs.contains(mcc) {
                    Outcome::NeedsApproval(reason::MCC.into())
                } else if *amount > mandate.max_per_tx {
                    Outcome::NeedsApproval(reason::PER_TX.into())
                } else if new_total > mandate.max_total {
                    Outcome::NeedsApproval(reason::TOTAL.into())
                } else if mandate.refundable_only && !*refundable {
                    Outcome::NeedsApproval(reason::NON_REFUNDABLE.into())
                } else {
                    Outcome::Allowed
                }
            }
            // Yellow data access: the allowed_fields check above already passed.
            // ReadOnlyBrowse is never Yellow.
            ActionKind::DataAccess { .. } | ActionKind::ReadOnlyBrowse => Outcome::Allowed,
        },
    }
}

/// Cumulative spend to carry into the next decision: the previous running
/// total plus the previous amount, only if the previous outcome was `Allowed`.
/// Returns `None` on overflow (cannot happen after an `Allowed` outcome, since
/// `evaluate` denies on overflow).
pub fn spent_after(prev_spent: Cents, prev_kind: &ActionKind, prev_outcome: &Outcome) -> Option<Cents> {
    if prev_outcome.is_allowed() {
        prev_spent.checked_add(prev_kind.spend_amount())
    } else {
        Some(prev_spent)
    }
}

/// Add spends that the human approved by countersignature since the previous
/// decision. They consume the mandate's budget like any other spend.
/// Saturates: a total at `u64::MAX` makes every further spend overflow and
/// be Denied.
pub fn add_countersigned(spent: Cents, amounts: impl IntoIterator<Item = Cents>) -> Cents {
    amounts.into_iter().fold(spent, |acc, a| acc.saturating_add(a))
}

/// Matrix invariants (spec 4.4). Phase 1 simplification: `version >= 1`
/// rather than "exactly previous + 1".
pub fn validate_matrix(matrix: &PolicyMatrix) -> Result<(), String> {
    if matrix.version < 1 {
        return Err("matrix version must be >= 1".into());
    }
    if matrix.yellow_max_spend == 0 {
        return Err("yellow_max_spend must be > 0".into());
    }
    for (i, (field, tier)) in matrix.field_tiers.iter().enumerate() {
        if field.is_pinned_red() && *tier != Tier::Red {
            return Err(format!("{field:?} must be Red"));
        }
        if matrix.field_tiers[..i].iter().any(|(f, _)| f == field) {
            return Err(format!("{field:?} listed more than once"));
        }
    }
    Ok(())
}

/// Mandate shape checks (spec section 5, `TaskMandate` row). The check that
/// `policy_version` matches an existing matrix needs the DHT and lives in the
/// integrity zome.
pub fn validate_mandate(mandate: &TaskMandate) -> Result<(), String> {
    if mandate.not_before_us >= mandate.expires_at_us {
        return Err("not_before must be before expires_at".into());
    }
    match mandate.expires_at_us.checked_sub(mandate.not_before_us) {
        Some(window) if window <= MAX_MANDATE_WINDOW_US => {}
        _ => return Err("mandate window must be 30 days or less".into()),
    }
    if mandate.max_per_tx > mandate.max_total {
        return Err("max_per_tx must be <= max_total".into());
    }
    let c = mandate.currency.as_bytes();
    if c.len() != 3 || !c.iter().all(|b| b.is_ascii_lowercase()) {
        return Err("currency must be 3 lowercase letters".into());
    }
    Ok(())
}

/// Canonical bytes the AI agent signs for a request.
///
/// Hand-rolled, length-prefixed encoding so the bytes do not depend on any
/// serializer's configuration. `mandate_hash` is the raw bytes of the
/// mandate's ActionHash.
pub fn canonical_request_bytes(
    mandate_hash: &[u8],
    agent_key: &[u8; 32],
    kind: &ActionKind,
    nonce: &[u8; 16],
) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::with_capacity(160);
    put(&mut out, REQUEST_SIG_DOMAIN);
    put(&mut out, mandate_hash);
    put(&mut out, agent_key);
    match kind {
        ActionKind::ReadOnlyBrowse => out.push(0),
        ActionKind::DataAccess { field } => {
            out.push(1);
            out.push(field.tag());
        }
        ActionKind::Spend {
            amount,
            currency,
            merchant,
            mcc,
            refundable,
        } => {
            out.push(2);
            out.extend_from_slice(&amount.to_le_bytes());
            put(&mut out, currency.as_bytes());
            put(&mut out, merchant.as_bytes());
            put(&mut out, mcc.as_bytes());
            out.push(u8::from(*refundable));
        }
    }
    put(&mut out, nonce);
    out
}
