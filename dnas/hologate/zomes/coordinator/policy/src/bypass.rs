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

/// Try to record a made-up "Yellow, Allowed" decision for a request,
/// ignoring what the policy says.
#[hdk_extern]
pub fn debug_force_allowed_decision(request: ActionHash) -> ExternResult<ActionHash> {
    let entry: ActionRequest = entry_of(&local_record(&request, "request")?)?;
    let mandate: TaskMandateEntry = entry_of(&local_record(&entry.mandate, "mandate")?)?;
    create_entry(EntryTypes::ActionDecision(ActionDecision {
        request,
        mandate: entry.mandate,
        matrix: mandate.matrix,
        tier: Tier::Yellow,
        outcome: Outcome::Allowed,
        spent_so_far: 0,
        prev_decision: None,
    }))
}

/// Try to rewrite a recorded decision as Allowed.
#[hdk_extern]
pub fn debug_update_decision(decision: ActionHash) -> ExternResult<ActionHash> {
    let mut entry: ActionDecision = entry_of(&local_record(&decision, "decision")?)?;
    entry.outcome = Outcome::Allowed;
    update_entry(decision, EntryTypes::ActionDecision(entry))
}

/// Try to delete any record (decisions, requests, grants are append-only).
#[hdk_extern]
pub fn debug_delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}
