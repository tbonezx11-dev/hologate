//! TEST ONLY. Compiled only with the `bypass-test` cargo feature, never in
//! default builds. These functions behave like a buggy or malicious
//! coordinator: they try to write records the policy forbids. They exist to
//! prove that the integrity zome refuses them.

use crate::*;

/// Try to grant execution for a decision with no countersign.
#[hdk_extern]
pub fn debug_force_grant(decision: ActionHash) -> ExternResult<ActionHash> {
    create_entry(EntryTypes::ExecutionGrant(ExecutionGrant {
        decision,
        countersign: None,
    }))
}

/// How the cheating coordinator wants to mis-describe a mandate's state.
/// `None` means "use the honest value".
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DebugDecide {
    pub request: ActionRequest,
    /// When true, claim `prev_decision` (which may be `None`: "no decision yet").
    pub override_prev: bool,
    pub prev_decision: Option<ActionHash>,
    pub spent_so_far: Option<Cents>,
    pub matrix: Option<ActionHash>,
    /// Ignore the policy and record this tier and outcome.
    pub force: Option<(Tier, Outcome)>,
}

/// `request_action` as a cheating coordinator would run it: no revocation or
/// replay check, and any part of the mandate's state can be lied about.
#[hdk_extern]
pub fn debug_decide(input: DebugDecide) -> ExternResult<DecisionView> {
    let honest = mandate_state(&input.request.mandate)?;
    let state = MandateState {
        prev_decision: if input.override_prev {
            input.prev_decision
        } else {
            honest.prev_decision
        },
        spent_so_far: input.spent_so_far.unwrap_or(honest.spent_so_far),
        matrix: input.matrix.unwrap_or(honest.matrix),
    };
    record_request(input.request, state, input.force)
}

/// Try to record a second decision for a request that was already decided.
#[hdk_extern]
pub fn debug_redecide(decision: ActionHash) -> ExternResult<ActionHash> {
    let old = decision_at(&decision)?;
    let state = mandate_state(&old.mandate)?;
    create_entry(EntryTypes::ActionDecision(ActionDecision {
        request: old.request,
        mandate: old.mandate,
        matrix: state.matrix,
        tier: Tier::Yellow,
        outcome: Outcome::Allowed,
        spent_so_far: state.spent_so_far,
        prev_decision: state.prev_decision,
    }))
}

/// Try to rewrite a recorded decision as Allowed.
#[hdk_extern]
pub fn debug_update_decision(decision: ActionHash) -> ExternResult<ActionHash> {
    let mut entry = decision_at(&decision)?;
    entry.outcome = Outcome::Allowed;
    update_entry(decision, EntryTypes::ActionDecision(entry))
}

/// Try to delete any record (decisions, requests, grants are append-only).
#[hdk_extern]
pub fn debug_delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}

/// Try to point the decision-to-grant index at something else.
#[hdk_extern]
pub fn debug_link(input: (ActionHash, ActionHash)) -> ExternResult<ActionHash> {
    create_link(input.0, input.1, LinkTypes::DecisionToGrant, ())
}
