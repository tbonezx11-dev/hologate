//! HoloGate coordinator zome: the functions the principal and the AI agent
//! call. It decides and logs; `policy_integrity` enforces. A bug here can
//! produce a failed call, but not an invalid record on the chain.

use hdk::prelude::*;
use policy_integrity::hologate_policy::{classify, evaluate, spent_after, Cents, Outcome, Request, Tier};
use policy_integrity::*;
use std::collections::{BTreeSet, HashSet};

mod evidence;
pub use evidence::*;

#[cfg(feature = "bypass-test")]
mod bypass;
#[cfg(feature = "bypass-test")]
pub use bypass::*;

#[hdk_extern]
pub fn init() -> ExternResult<InitCallbackResult> {
    Ok(InitCallbackResult::Pass)
}

// ---------- shared helpers ----------

pub(crate) fn guest_err(msg: impl Into<String>) -> WasmError {
    wasm_error!(WasmErrorInner::Guest(msg.into()))
}

/// Defence in depth: these functions are also simply absent from the AI
/// agent's cap grant, so the conductor refuses them before this runs.
fn assert_principal() -> ExternResult<()> {
    if call_info()?.provenance != agent_info()?.agent_initial_pubkey {
        return Err(guest_err("only the principal may call this function"));
    }
    Ok(())
}

/// All records of one entry type on the principal's own chain, oldest first.
pub(crate) fn chain_records(unit: UnitEntryTypes) -> ExternResult<Vec<Record>> {
    let entry_type: EntryType = unit.try_into()?;
    query(
        ChainQueryFilter::new()
            .entry_type(entry_type)
            .include_entries(true),
    )
}

pub(crate) fn entry_of<T>(record: &Record) -> ExternResult<T>
where
    T: TryFrom<SerializedBytes, Error = SerializedBytesError>,
{
    record
        .entry()
        .to_app_option::<T>()
        .map_err(|e| guest_err(format!("could not decode entry: {e:?}")))?
        .ok_or_else(|| guest_err("record has no app entry"))
}

pub(crate) fn local_record(hash: &ActionHash, what: &str) -> ExternResult<Record> {
    get(hash.clone(), GetOptions::local())?.ok_or_else(|| guest_err(format!("{what} not found")))
}

fn is_revoked(mandate: &ActionHash) -> ExternResult<bool> {
    match get_details(mandate.clone(), GetOptions::local())? {
        Some(Details::Record(details)) => Ok(!details.deletes.is_empty()),
        _ => Err(guest_err("mandate not found")),
    }
}

/// The principal's current policy matrix: the most recent one on the chain.
fn latest_matrix() -> ExternResult<Option<(ActionHash, PolicyMatrixEntry)>> {
    match chain_records(UnitEntryTypes::PolicyMatrix)?.last() {
        Some(record) => Ok(Some((record.action_address().clone(), entry_of(record)?))),
        None => Ok(None),
    }
}

/// Latest decision recorded under a mandate, with its hash.
fn latest_decision(mandate: &ActionHash) -> ExternResult<Option<(ActionHash, ActionDecision)>> {
    for record in chain_records(UnitEntryTypes::ActionDecision)?.iter().rev() {
        let decision: ActionDecision = entry_of(record)?;
        if &decision.mandate == mandate {
            return Ok(Some((record.action_address().clone(), decision)));
        }
    }
    Ok(None)
}

pub(crate) fn decision_for(request: &ActionHash) -> ExternResult<Option<(ActionHash, ActionDecision)>> {
    for record in chain_records(UnitEntryTypes::ActionDecision)? {
        let decision: ActionDecision = entry_of(&record)?;
        if &decision.request == request {
            return Ok(Some((record.action_address().clone(), decision)));
        }
    }
    Ok(None)
}

pub(crate) fn grant_for(decision: &ActionHash) -> ExternResult<Option<(ActionHash, ExecutionGrant)>> {
    for record in chain_records(UnitEntryTypes::ExecutionGrant)? {
        let grant: ExecutionGrant = entry_of(&record)?;
        if &grant.decision == decision {
            return Ok(Some((record.action_address().clone(), grant)));
        }
    }
    Ok(None)
}

// ---------- principal functions ----------

#[hdk_extern]
pub fn set_policy_matrix(matrix: PolicyMatrixEntry) -> ExternResult<ActionHash> {
    assert_principal()?;
    // Integrity only requires version >= 1 (Phase 1). The coordinator keeps
    // versions strictly sequential so a new matrix always supersedes the old.
    let expected = match latest_matrix()? {
        Some((_, current)) => current.matrix.version.saturating_add(1),
        None => 1,
    };
    if matrix.matrix.version != expected {
        return Err(guest_err(format!(
            "matrix version must be {expected}, got {}",
            matrix.matrix.version
        )));
    }
    create_entry(EntryTypes::PolicyMatrix(matrix))
}

#[hdk_extern]
pub fn create_mandate(mandate: TaskMandateEntry) -> ExternResult<ActionHash> {
    assert_principal()?;
    create_entry(EntryTypes::TaskMandate(mandate))
}

/// Give one AI agent key an assigned capability for exactly two functions.
#[hdk_extern]
pub fn grant_agent(agent: AgentPubKey) -> ExternResult<CapSecret> {
    assert_principal()?;
    let secret = generate_cap_secret()?;
    let zome = zome_info()?.name;
    let functions: HashSet<GrantedFunction> = ["request_action", "get_decision"]
        .into_iter()
        .map(|f| (zome.clone(), FunctionName::from(f)))
        .collect();
    create_cap_grant(CapGrant::new_zome_call_grant(
        "hologate-agent".into(),
        GrantConstraint::Assigned {
            secret,
            assignees: BTreeSet::from([agent]),
        },
        GrantedFunctions::Listed(functions),
    ))?;
    Ok(secret)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CountersignInput {
    pub request: ActionHash,
    pub approver_sig: Signature,
}

/// Record the human's countersignature and, if it is valid, the execution grant.
#[hdk_extern]
pub fn countersign(input: CountersignInput) -> ExternResult<DecisionView> {
    assert_principal()?;
    let (decision_hash, decision) =
        decision_for(&input.request)?.ok_or_else(|| guest_err("no decision for this request"))?;
    if !decision.outcome.is_pending_human() {
        return Err(guest_err(format!(
            "decision outcome is {:?}; nothing to countersign",
            decision.outcome
        )));
    }
    if grant_for(&decision_hash)?.is_some() {
        return Err(guest_err("this decision already has an execution grant"));
    }
    let countersign = create_entry(EntryTypes::Countersign(Countersign {
        request: input.request.clone(),
        approver_sig: input.approver_sig,
    }))?;
    let grant = create_entry(EntryTypes::ExecutionGrant(ExecutionGrant {
        decision: decision_hash.clone(),
        countersign: Some(countersign),
    }))?;
    Ok(DecisionView {
        request: input.request,
        decision: decision_hash,
        grant: Some(grant),
        tier: decision.tier,
        outcome: decision.outcome,
        spent_so_far: decision.spent_so_far,
    })
}

#[hdk_extern]
pub fn revoke_mandate(mandate: ActionHash) -> ExternResult<ActionHash> {
    assert_principal()?;
    delete_entry(mandate)
}

// ---------- AI agent functions (reachable through the cap grant) ----------

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DecisionView {
    pub request: ActionHash,
    pub decision: ActionHash,
    /// Present only when the action may be executed.
    pub grant: Option<ActionHash>,
    pub tier: Tier,
    pub outcome: Outcome,
    pub spent_so_far: Cents,
}

/// Record a signed request, decide it, and record the decision. An execution
/// grant is written only when the outcome is `Allowed`.
#[hdk_extern]
pub fn request_action(request: ActionRequest) -> ExternResult<DecisionView> {
    // Checks the integrity zome cannot make: revocation and nonce replay.
    if is_revoked(&request.mandate)? {
        return Err(guest_err("mandate has been revoked"));
    }
    for record in chain_records(UnitEntryTypes::ActionRequest)? {
        let earlier: ActionRequest = entry_of(&record)?;
        if earlier.nonce == request.nonce {
            return Err(guest_err("nonce has already been used"));
        }
    }

    let mandate: TaskMandateEntry = entry_of(&local_record(&request.mandate, "mandate")?)?;
    let (matrix_hash, matrix) =
        latest_matrix()?.ok_or_else(|| guest_err("no policy matrix has been set"))?;

    let (prev_decision, spent_so_far) = match latest_decision(&request.mandate)? {
        None => (None, 0),
        Some((hash, prev)) => {
            let prev_request: ActionRequest = entry_of(&local_record(&prev.request, "request")?)?;
            let spent = spent_after(prev.spent_so_far, &prev_request.kind, &prev.outcome)
                .ok_or_else(|| guest_err("cumulative spend overflow"))?;
            (Some(hash), spent)
        }
    };

    let request_hash = create_entry(EntryTypes::ActionRequest(request.clone()))?;
    // "Now" for the policy is the recorded time of the request itself, so the
    // integrity zome can re-derive exactly the same answer.
    let at_us = local_record(&request_hash, "request")?
        .action()
        .timestamp()
        .as_micros();

    let tier = classify(&matrix.matrix, &request.kind);
    let outcome = evaluate(
        &matrix.matrix,
        &mandate.mandate,
        &Request {
            agent_key: request.agent_key,
            kind: request.kind.clone(),
        },
        at_us,
        spent_so_far,
    );

    let decision_hash = create_entry(EntryTypes::ActionDecision(ActionDecision {
        request: request_hash.clone(),
        mandate: request.mandate.clone(),
        matrix: matrix_hash,
        tier,
        outcome: outcome.clone(),
        spent_so_far,
        prev_decision,
    }))?;

    let grant = if outcome.is_allowed() {
        Some(create_entry(EntryTypes::ExecutionGrant(ExecutionGrant {
            decision: decision_hash.clone(),
            countersign: None,
        }))?)
    } else {
        None
    };

    Ok(DecisionView {
        request: request_hash,
        decision: decision_hash,
        grant,
        tier,
        outcome,
        spent_so_far,
    })
}

#[hdk_extern]
pub fn get_decision(request: ActionHash) -> ExternResult<Option<DecisionView>> {
    let Some((decision_hash, decision)) = decision_for(&request)? else {
        return Ok(None);
    };
    let grant = grant_for(&decision_hash)?.map(|(hash, _)| hash);
    Ok(Some(DecisionView {
        request,
        decision: decision_hash,
        grant,
        tier: decision.tier,
        outcome: decision.outcome,
        spent_so_far: decision.spent_so_far,
    }))
}
