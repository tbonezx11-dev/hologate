//! HoloGate coordinator zome: the functions the principal and the AI agent
//! call. It decides and logs; `policy_integrity` enforces. A bug here can
//! produce a failed call, but not an invalid record on the chain.
//!
//! Nothing on the request path reads the whole chain. Lookups are by hash,
//! by link, or by walking a short, bounded slice back from the chain head.

use hdk::prelude::*;
use policy_integrity::hologate_policy::{
    add_countersigned, classify, evaluate, spent_after, Cents, Outcome, Request, Tier,
};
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

// Who may call what is decided by Holochain capability grants, not by code
// in this zome. The AI agent's grant (see `grant_agent`) lists exactly
// `request_action` and `get_decision`; the conductor refuses anything else
// before zome code runs. The principal's own client is given its grant
// through the conductor's admin interface, which only the machine's owner
// can reach.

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

/// A record by its action hash. Unlike `get`, this still returns a record
/// that has been deleted (a revoked mandate stays on the record).
pub(crate) fn local_record(hash: &ActionHash, what: &str) -> ExternResult<Record> {
    match get_details(hash.clone(), GetOptions::local())? {
        Some(Details::Record(details)) => Ok(details.record),
        _ => Err(guest_err(format!("{what} not found"))),
    }
}

fn is_revoked(mandate: &ActionHash) -> ExternResult<bool> {
    match get_details(mandate.clone(), GetOptions::local())? {
        Some(Details::Record(details)) => Ok(!details.deletes.is_empty()),
        _ => Err(guest_err("mandate not found")),
    }
}

/// The principal's current policy matrix. Reads the whole chain, so it is
/// used only by the rare principal calls, never on the request path.
fn latest_matrix() -> ExternResult<Option<(ActionHash, PolicyMatrixEntry)>> {
    let entry_type: EntryType = UnitEntryTypes::PolicyMatrix.try_into()?;
    let records = query(
        ChainQueryFilter::new()
            .entry_type(entry_type)
            .include_entries(true),
    )?;
    match records.last() {
        Some(record) => Ok(Some((record.action_address().clone(), entry_of(record)?))),
        None => Ok(None),
    }
}

/// Where a mandate stands right now, as the integrity zome will re-derive it.
pub(crate) struct MandateState {
    pub prev_decision: Option<ActionHash>,
    pub spent_so_far: Cents,
    /// The principal's latest matrix as of the chain head.
    pub matrix: ActionHash,
}

fn typed_entry(def: &AppEntryDef, entry_hash: &EntryHash) -> ExternResult<Option<EntryTypes>> {
    let entry = must_get_entry(entry_hash.clone())?;
    EntryTypes::deserialize_from_type(def.zome_index(), def.entry_index(), entry.as_content())
}

/// Walk back from the chain head to the latest decision under this mandate
/// (or to the mandate's creation), collecting what happened in between:
/// a newer matrix, and spends the human countersigned.
///
/// The walk starts with a few actions and widens only if it has to, so in
/// steady use it touches a handful of records however long the chain is.
pub(crate) fn mandate_state(mandate_hash: &ActionHash) -> ExternResult<MandateState> {
    let mandate_record = local_record(mandate_hash, "mandate")?;
    let mandate: TaskMandateEntry = entry_of(&mandate_record)?;
    let mandate_seq = mandate_record.action().action_seq();

    let info = agent_info()?;
    let (head, head_seq, _) = info.chain_head;
    let span = head_seq.saturating_sub(mandate_seq).saturating_add(1);

    let mut take: u32 = 8;
    loop {
        let n = take.min(span);
        let activity = must_get_agent_activity(
            info.agent_initial_pubkey.clone(),
            ChainFilter::take(head.clone(), n),
        )?;

        let mut newer_matrix: Option<ActionHash> = None;
        let mut countersigned: Vec<Cents> = Vec::new();
        // Newest first.
        for item in &activity {
            let hash = item.action.as_hash();
            if hash == mandate_hash {
                break;
            }
            let ActionData::Create(CreateData {
                entry_type: EntryType::App(def),
                entry_hash,
            }) = &item.action.action().data
            else {
                continue;
            };
            match unit_type_of(def)? {
                Some(UnitEntryTypes::PolicyMatrix) => {
                    if newer_matrix.is_none() {
                        newer_matrix = Some(hash.clone());
                    }
                }
                Some(UnitEntryTypes::ExecutionGrant) => {
                    if let Some(EntryTypes::ExecutionGrant(grant)) = typed_entry(def, entry_hash)? {
                        if grant.countersign.is_some() {
                            let granted: ActionDecision =
                                entry_of(&local_record(&grant.decision, "decision")?)?;
                            if &granted.mandate == mandate_hash {
                                let request: ActionRequest =
                                    entry_of(&local_record(&granted.request, "request")?)?;
                                countersigned.push(request.kind.spend_amount());
                            }
                        }
                    }
                }
                Some(UnitEntryTypes::ActionDecision) => {
                    if let Some(EntryTypes::ActionDecision(prev)) = typed_entry(def, entry_hash)? {
                        if &prev.mandate == mandate_hash {
                            let prev_request: ActionRequest =
                                entry_of(&local_record(&prev.request, "request")?)?;
                            let base = spent_after(prev.spent_so_far, &prev_request.kind, &prev.outcome)
                                .ok_or_else(|| guest_err("cumulative spend overflow"))?;
                            return Ok(MandateState {
                                prev_decision: Some(hash.clone()),
                                spent_so_far: add_countersigned(base, countersigned),
                                matrix: newer_matrix.unwrap_or(prev.matrix),
                            });
                        }
                    }
                }
                _ => {}
            }
        }

        if n >= span {
            // Reached the mandate's creation: no decision under it yet.
            return Ok(MandateState {
                prev_decision: None,
                spent_so_far: add_countersigned(0, countersigned),
                matrix: newer_matrix.unwrap_or(mandate.matrix),
            });
        }
        take = take.saturating_mul(4);
    }
}

/// The execution grant for a decision, if there is one. By entry hash for an
/// Allowed decision (its grant's content is fully determined), by index link
/// for a countersigned one.
pub(crate) fn grant_for(
    decision_hash: &ActionHash,
    decision: &ActionDecision,
) -> ExternResult<Option<ActionHash>> {
    if decision.outcome.is_allowed() {
        let entry_hash = hash_entry(&ExecutionGrant {
            decision: decision_hash.clone(),
            countersign: None,
        })?;
        return Ok(get(entry_hash, GetOptions::local())?.map(|r| r.action_address().clone()));
    }
    let links = get_links(
        LinkQuery::try_new(decision_hash.clone(), LinkTypes::DecisionToGrant)?,
        GetStrategy::Local,
    )?;
    Ok(links.into_iter().find_map(|l| l.target.into_action_hash()))
}

pub(crate) fn decision_at(hash: &ActionHash) -> ExternResult<ActionDecision> {
    entry_of(&local_record(hash, "decision")?)
}

// ---------- principal functions ----------

#[hdk_extern]
pub fn set_policy_matrix(matrix: PolicyMatrixEntry) -> ExternResult<ActionHash> {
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
    create_entry(EntryTypes::TaskMandate(mandate))
}

/// Give one AI agent key an assigned capability for exactly two functions.
#[hdk_extern]
pub fn grant_agent(agent: AgentPubKey) -> ExternResult<CapSecret> {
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
    /// The parked decision being approved.
    pub decision: ActionHash,
    /// Approver key's ed25519 signature over the raw 39 bytes of the
    /// decision's request hash.
    pub approver_sig: Signature,
}

/// Record the human's countersignature and, if it is valid, the execution grant.
#[hdk_extern]
pub fn countersign(input: CountersignInput) -> ExternResult<DecisionView> {
    let decision = decision_at(&input.decision)?;
    if !decision.outcome.is_pending_human() {
        return Err(guest_err(format!(
            "decision outcome is {:?}; nothing to countersign",
            decision.outcome
        )));
    }
    if grant_for(&input.decision, &decision)?.is_some() {
        return Err(guest_err("this decision already has an execution grant"));
    }
    let countersign = create_entry(EntryTypes::Countersign(Countersign {
        request: decision.request.clone(),
        approver_sig: input.approver_sig,
    }))?;
    let grant = create_entry(EntryTypes::ExecutionGrant(ExecutionGrant {
        decision: input.decision.clone(),
        countersign: Some(countersign),
    }))?;
    create_link(
        input.decision.clone(),
        grant.clone(),
        LinkTypes::DecisionToGrant,
        (),
    )?;
    Ok(DecisionView {
        request: decision.request,
        decision: input.decision,
        grant: Some(grant),
        tier: decision.tier,
        outcome: decision.outcome,
        spent_so_far: decision.spent_so_far,
    })
}

/// Decisions still waiting for the human, newest first, found by walking
/// back up to `lookback` actions from the chain head.
#[hdk_extern]
pub fn pending_decisions(lookback: u32) -> ExternResult<Vec<DecisionView>> {
    let info = agent_info()?;
    let (head, head_seq, _) = info.chain_head;
    let n = lookback.clamp(1, head_seq.saturating_add(1));
    let activity = must_get_agent_activity(info.agent_initial_pubkey, ChainFilter::take(head, n))?;
    let mut pending = Vec::new();
    for item in &activity {
        let ActionData::Create(CreateData {
            entry_type: EntryType::App(def),
            entry_hash,
        }) = &item.action.action().data
        else {
            continue;
        };
        if unit_type_of(def)? != Some(UnitEntryTypes::ActionDecision) {
            continue;
        }
        let Some(EntryTypes::ActionDecision(decision)) = typed_entry(def, entry_hash)? else {
            continue;
        };
        let hash = item.action.as_hash().clone();
        if decision.outcome.is_pending_human() && grant_for(&hash, &decision)?.is_none() {
            pending.push(DecisionView {
                request: decision.request,
                decision: hash,
                grant: None,
                tier: decision.tier,
                outcome: decision.outcome,
                spent_so_far: decision.spent_so_far,
            });
        }
    }
    Ok(pending)
}

#[hdk_extern]
pub fn revoke_mandate(mandate: ActionHash) -> ExternResult<ActionHash> {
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

/// Write the request, the decision and (only if Allowed) the grant, using
/// the given view of the mandate's state.
pub(crate) fn record_request(
    request: ActionRequest,
    state: MandateState,
    forced: Option<(Tier, Outcome)>,
) -> ExternResult<DecisionView> {
    let mandate: TaskMandateEntry = entry_of(&local_record(&request.mandate, "mandate")?)?;
    let matrix: PolicyMatrixEntry = entry_of(&local_record(&state.matrix, "matrix")?)?;

    let request_hash = create_entry(EntryTypes::ActionRequest(request.clone()))?;
    // "Now" for the policy is the recorded time of the request itself, so the
    // integrity zome can re-derive exactly the same answer.
    let at_us = local_record(&request_hash, "request")?
        .action()
        .timestamp()
        .as_micros();

    let (tier, outcome) = match forced {
        Some(forced) => forced,
        None => (
            classify(&matrix.matrix, &request.kind),
            evaluate(
                &matrix.matrix,
                &mandate.mandate,
                &Request {
                    agent_key: request.agent_key,
                    kind: request.kind.clone(),
                },
                at_us,
                state.spent_so_far,
            ),
        ),
    };

    let decision_hash = create_entry(EntryTypes::ActionDecision(ActionDecision {
        request: request_hash.clone(),
        mandate: request.mandate.clone(),
        matrix: state.matrix,
        tier,
        outcome: outcome.clone(),
        spent_so_far: state.spent_so_far,
        prev_decision: state.prev_decision,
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
        spent_so_far: state.spent_so_far,
    })
}

/// Record a signed request, decide it, and record the decision. An execution
/// grant is written only when the outcome is `Allowed`.
#[hdk_extern]
pub fn request_action(request: ActionRequest) -> ExternResult<DecisionView> {
    if is_revoked(&request.mandate)? {
        return Err(guest_err("mandate has been revoked"));
    }
    // Replay: the identical signed request is already on the chain. The nonce
    // is what makes two otherwise equal requests different.
    if get(hash_entry(&request)?, GetOptions::local())?.is_some() {
        return Err(guest_err("this signed request has already been submitted"));
    }
    let state = mandate_state(&request.mandate)?;
    record_request(request, state, None)
}

/// Look up a decision by its hash (returned by `request_action`).
#[hdk_extern]
pub fn get_decision(decision: ActionHash) -> ExternResult<Option<DecisionView>> {
    let Some(record) = get(decision.clone(), GetOptions::local())? else {
        return Ok(None);
    };
    let entry: ActionDecision = entry_of(&record)?;
    let grant = grant_for(&decision, &entry)?;
    Ok(Some(DecisionView {
        request: entry.request,
        decision,
        grant,
        tier: entry.tier,
        outcome: entry.outcome,
        spent_so_far: entry.spent_so_far,
    }))
}
