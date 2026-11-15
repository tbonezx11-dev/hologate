//! HoloGate integrity zome: entry types and the validation rules that every
//! node enforces. The coordinator decides and logs; this zome is what makes a
//! wrong or malicious decision impossible to commit.
//!
//! Validation is deterministic: it uses only `must_get_valid_record`,
//! ed25519 verification and the pure `hologate_policy` crate. "Now" is the
//! timestamp of the referenced request action, never the system clock.

use hdi::prelude::*;
pub use hologate_policy;
use hologate_policy::{
    canonical_request_bytes, classify, evaluate, spent_after, validate_mandate, validate_matrix,
    ActionKind, Cents, Outcome, PolicyMatrix, Request, TaskMandate, Tier,
};

/// The principal's 3-tier policy plus the key that may countersign Red actions.
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct PolicyMatrixEntry {
    pub matrix: PolicyMatrix,
    /// ed25519 public key the human uses only to countersign.
    pub approver_key: [u8; 32],
}

/// A scoped delegation to one AI agent key, signed (authored) by the principal.
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct TaskMandateEntry {
    pub mandate: TaskMandate,
    /// The `PolicyMatrixEntry` this mandate was signed under.
    pub matrix: ActionHash,
}

/// What the AI agent asked for, signed by the AI agent's own key.
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct ActionRequest {
    pub mandate: ActionHash,
    /// The key the requester claims to be. `agent_sig` must verify against it.
    /// If it is not the mandate's key the request is recorded and Denied.
    pub agent_key: [u8; 32],
    pub kind: ActionKind,
    pub nonce: [u8; 16],
    /// ed25519 over `canonical_request_bytes(mandate, agent_key, kind, nonce)`.
    pub agent_sig: Signature,
}

/// The policy outcome for one request. Always recorded, including refusals.
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct ActionDecision {
    pub request: ActionHash,
    /// Must equal the request's mandate. Stored so the chain of decisions for
    /// one mandate can be followed without fetching every request.
    pub mandate: ActionHash,
    /// The `PolicyMatrixEntry` the request was judged under: the principal's
    /// current matrix when the request arrived. If the principal has moved to
    /// a newer matrix than the mandate was signed under, the versions differ
    /// and the outcome is Denied.
    pub matrix: ActionHash,
    pub tier: Tier,
    pub outcome: Outcome,
    /// Cumulative amount Allowed under this mandate before this request.
    pub spent_so_far: Cents,
    /// Previous decision under the same mandate, if any.
    pub prev_decision: Option<ActionHash>,
}

/// The human's countersignature on one request, made with the approver key.
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct Countersign {
    pub request: ActionHash,
    /// ed25519 over the raw 39 bytes of the request's ActionHash.
    pub approver_sig: Signature,
}

/// The hard lock. Only this entry means "this action may be executed".
#[hdk_entry_helper]
#[derive(Clone, PartialEq)]
pub struct ExecutionGrant {
    pub decision: ActionHash,
    pub countersign: Option<ActionHash>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
#[hdk_entry_types]
#[unit_enum(UnitEntryTypes)]
pub enum EntryTypes {
    PolicyMatrix(PolicyMatrixEntry),
    TaskMandate(TaskMandateEntry),
    ActionRequest(ActionRequest),
    ActionDecision(ActionDecision),
    Countersign(Countersign),
    ExecutionGrant(ExecutionGrant),
}

// ---------- validation plumbing ----------

/// A validation failure: either the data is invalid, or the host call failed
/// (for example a dependency that is not available yet).
enum Fail {
    Invalid(String),
    Host(WasmError),
}

impl From<WasmError> for Fail {
    fn from(e: WasmError) -> Self {
        Fail::Host(e)
    }
}

type Check<T> = Result<T, Fail>;

fn invalid<T>(msg: impl Into<String>) -> Check<T> {
    Err(Fail::Invalid(msg.into()))
}

fn finish(result: Check<()>) -> ExternResult<ValidateCallbackResult> {
    match result {
        Ok(()) => Ok(ValidateCallbackResult::Valid),
        Err(Fail::Invalid(msg)) => Ok(ValidateCallbackResult::Invalid(msg)),
        Err(Fail::Host(e)) => Err(e),
    }
}

/// A valid record created in this zome, with its header.
struct Fetched {
    header: ActionHeader,
    entry: EntryTypes,
}

/// Fetch a record that must be a valid `Create` of one of this zome's entry types.
fn fetch(hash: &ActionHash, what: &str) -> Check<Fetched> {
    let record = must_get_valid_record(hash.clone())?;
    let action = record.action().clone();
    let ActionData::Create(CreateData {
        entry_type: EntryType::App(def),
        ..
    }) = &action.data
    else {
        return invalid(format!("{what}: referenced action is not an app entry create"));
    };
    let Some(entry) = record.entry().as_option() else {
        return invalid(format!("{what}: referenced record has no entry"));
    };
    match EntryTypes::deserialize_from_type(def.zome_index(), def.entry_index(), entry)? {
        Some(entry) => Ok(Fetched {
            header: action.header,
            entry,
        }),
        None => invalid(format!("{what}: referenced entry is not a HoloGate entry")),
    }
}

fn fetch_matrix(hash: &ActionHash) -> Check<(ActionHeader, PolicyMatrixEntry)> {
    match fetch(hash, "matrix")? {
        Fetched {
            header,
            entry: EntryTypes::PolicyMatrix(e),
        } => Ok((header, e)),
        _ => invalid("referenced matrix is not a PolicyMatrix"),
    }
}

fn fetch_mandate(hash: &ActionHash) -> Check<(ActionHeader, TaskMandateEntry)> {
    match fetch(hash, "mandate")? {
        Fetched {
            header,
            entry: EntryTypes::TaskMandate(e),
        } => Ok((header, e)),
        _ => invalid("referenced mandate is not a TaskMandate"),
    }
}

fn fetch_request(hash: &ActionHash) -> Check<(ActionHeader, ActionRequest)> {
    match fetch(hash, "request")? {
        Fetched {
            header,
            entry: EntryTypes::ActionRequest(e),
        } => Ok((header, e)),
        _ => invalid("referenced request is not an ActionRequest"),
    }
}

fn fetch_decision(hash: &ActionHash) -> Check<(ActionHeader, ActionDecision)> {
    match fetch(hash, "decision")? {
        Fetched {
            header,
            entry: EntryTypes::ActionDecision(e),
        } => Ok((header, e)),
        _ => invalid("referenced decision is not an ActionDecision"),
    }
}

fn fetch_countersign(hash: &ActionHash) -> Check<(ActionHeader, Countersign)> {
    match fetch(hash, "countersign")? {
        Fetched {
            header,
            entry: EntryTypes::Countersign(e),
        } => Ok((header, e)),
        _ => invalid("referenced countersign is not a Countersign"),
    }
}

fn same_author(a: &AgentPubKey, b: &AgentPubKey, what: &str) -> Check<()> {
    if a == b {
        Ok(())
    } else {
        invalid(format!("{what} must be authored by the same principal"))
    }
}

fn verify_raw(key: &[u8; 32], sig: &Signature, data: Vec<u8>) -> Check<bool> {
    Ok(verify_signature_raw(
        AgentPubKey::from_raw_32(key.to_vec()),
        sig.clone(),
        data,
    )?)
}

// ---------- per-entry rules ----------

fn check_matrix(entry: &PolicyMatrixEntry) -> Check<()> {
    validate_matrix(&entry.matrix).or_else(invalid)
}

fn check_mandate(entry: &TaskMandateEntry, author: &AgentPubKey) -> Check<()> {
    validate_mandate(&entry.mandate).or_else(invalid)?;
    let (matrix_header, matrix) = fetch_matrix(&entry.matrix)?;
    same_author(&matrix_header.author, author, "mandate and its matrix")?;
    if entry.mandate.policy_version != matrix.matrix.version {
        return invalid("mandate policy_version does not match the referenced matrix");
    }
    Ok(())
}

fn check_request(entry: &ActionRequest, author: &AgentPubKey) -> Check<()> {
    let (mandate_header, _) = fetch_mandate(&entry.mandate)?;
    same_author(&mandate_header.author, author, "request and its mandate")?;
    let bytes = canonical_request_bytes(
        entry.mandate.get_raw_39(),
        &entry.agent_key,
        &entry.kind,
        &entry.nonce,
    );
    if !verify_raw(&entry.agent_key, &entry.agent_sig, bytes)? {
        return invalid("agent signature does not verify");
    }
    Ok(())
}

fn check_decision(entry: &ActionDecision, author: &AgentPubKey) -> Check<()> {
    let (request_header, request) = fetch_request(&entry.request)?;
    same_author(&request_header.author, author, "decision and its request")?;
    if entry.mandate != request.mandate {
        return invalid("decision mandate does not match the request's mandate");
    }
    let (_, mandate) = fetch_mandate(&request.mandate)?;
    let (matrix_header, matrix) = fetch_matrix(&entry.matrix)?;
    same_author(&matrix_header.author, author, "decision and its matrix")?;

    // Cumulative spend must follow from the previous decision under this mandate.
    let expected_spent = match &entry.prev_decision {
        None => 0,
        Some(prev_hash) => {
            let (prev_header, prev) = fetch_decision(prev_hash)?;
            same_author(&prev_header.author, author, "decision and its predecessor")?;
            if prev.mandate != entry.mandate {
                return invalid("prev_decision belongs to a different mandate");
            }
            let (_, prev_request) = fetch_request(&prev.request)?;
            match spent_after(prev.spent_so_far, &prev_request.kind, &prev.outcome) {
                Some(s) => s,
                None => return invalid("cumulative spend overflow"),
            }
        }
    };
    if entry.spent_so_far != expected_spent {
        return invalid(format!(
            "spent_so_far is {} but the decision chain gives {}",
            entry.spent_so_far, expected_spent
        ));
    }

    // Re-run the policy. "Now" is the moment the request was recorded.
    let tier = classify(&matrix.matrix, &request.kind);
    let outcome = evaluate(
        &matrix.matrix,
        &mandate.mandate,
        &Request {
            agent_key: request.agent_key,
            kind: request.kind.clone(),
        },
        request_header.timestamp.as_micros(),
        entry.spent_so_far,
    );
    if entry.tier != tier {
        return invalid(format!("tier is {:?} but policy gives {:?}", entry.tier, tier));
    }
    if entry.outcome != outcome {
        return invalid(format!(
            "outcome is {:?} but policy gives {:?}",
            entry.outcome, outcome
        ));
    }
    Ok(())
}

fn check_countersign(entry: &Countersign, author: &AgentPubKey) -> Check<()> {
    let (request_header, request) = fetch_request(&entry.request)?;
    same_author(&request_header.author, author, "countersign and its request")?;
    let (_, mandate) = fetch_mandate(&request.mandate)?;
    let (_, matrix) = fetch_matrix(&mandate.matrix)?;
    if !verify_raw(
        &matrix.approver_key,
        &entry.approver_sig,
        entry.request.get_raw_39().to_vec(),
    )? {
        return invalid("approver signature does not verify");
    }
    Ok(())
}

/// The hard lock.
fn check_grant(entry: &ExecutionGrant, author: &AgentPubKey) -> Check<()> {
    let (decision_header, decision) = fetch_decision(&entry.decision)?;
    same_author(&decision_header.author, author, "grant and its decision")?;

    // Any countersign referenced must be a valid one for the same request.
    if let Some(cs_hash) = &entry.countersign {
        let (cs_header, cs) = fetch_countersign(cs_hash)?;
        same_author(&cs_header.author, author, "grant and its countersign")?;
        if cs.request != decision.request {
            return invalid("countersign is for a different request");
        }
    }

    match &decision.outcome {
        Outcome::Allowed => Ok(()),
        Outcome::NeedsApproval(_) | Outcome::NeedsCountersign => {
            if entry.countersign.is_some() {
                Ok(())
            } else {
                invalid("execution grant requires a valid countersign for this decision")
            }
        }
        Outcome::Denied(_) => invalid("a Denied decision can never be granted"),
    }
}

fn check_create(entry: &EntryTypes, author: &AgentPubKey) -> Check<()> {
    match entry {
        EntryTypes::PolicyMatrix(e) => check_matrix(e),
        EntryTypes::TaskMandate(e) => check_mandate(e, author),
        EntryTypes::ActionRequest(e) => check_request(e, author),
        EntryTypes::ActionDecision(e) => check_decision(e, author),
        EntryTypes::Countersign(e) => check_countersign(e, author),
        EntryTypes::ExecutionGrant(e) => check_grant(e, author),
    }
}

/// Only a `TaskMandate` may be deleted (revocation), and only by its author.
/// Deletes of non-app entries (for example cap grants) are not our concern.
fn check_delete(action: &TypedAction<DeleteData>) -> Check<()> {
    let original = must_get_action(action.data.deletes_address.clone())?;
    let original = original.action();
    match original.entry_type() {
        Some(EntryType::App(_)) => {}
        _ => return Ok(()),
    }
    let fetched = fetch(&action.data.deletes_address, "delete target")?;
    match fetched.entry {
        EntryTypes::TaskMandate(_) => {
            same_author(&fetched.header.author, action.author(), "mandate and its revocation")
        }
        _ => invalid("this record is append-only and cannot be deleted"),
    }
}

const NO_UPDATES: &str = "HoloGate records are append-only and cannot be updated";
const NO_LINKS: &str = "There are no link types in this integrity zome";

// ---------- callbacks ----------

#[hdk_extern]
pub fn genesis_self_check(_data: GenesisSelfCheckData) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Valid)
}

pub fn validate_agent_joining(
    _agent_pub_key: AgentPubKey,
    _membrane_proof: &Option<MembraneProof>,
) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Valid)
}

#[hdk_extern]
pub fn validate(op: Op) -> ExternResult<ValidateCallbackResult> {
    match op.flattened::<EntryTypes, ()>()? {
        FlatOp::CreateEntry(op_entry) => match op_entry {
            OpEntry::CreateEntry { app_entry, action } => {
                finish(check_create(&app_entry, action.author()))
            }
            OpEntry::UpdateEntry { .. } => Ok(ValidateCallbackResult::Invalid(NO_UPDATES.into())),
            _ => Ok(ValidateCallbackResult::Valid),
        },
        FlatOp::Update(op_update) => match op_update {
            OpUpdate::Entry { .. } | OpUpdate::PrivateEntry { .. } => {
                Ok(ValidateCallbackResult::Invalid(NO_UPDATES.into()))
            }
            _ => Ok(ValidateCallbackResult::Valid),
        },
        FlatOp::Delete(OpDelete { action }) => finish(check_delete(&action)),
        FlatOp::Link(_) => Ok(ValidateCallbackResult::Invalid(NO_LINKS.into())),
        FlatOp::CreateRecord(op_record) => match op_record {
            OpRecord::CreateEntry { app_entry, action } => {
                finish(check_create(&app_entry, action.author()))
            }
            OpRecord::UpdateEntry { .. } | OpRecord::UpdatePrivateEntry { .. } => {
                Ok(ValidateCallbackResult::Invalid(NO_UPDATES.into()))
            }
            OpRecord::DeleteEntry { action } => finish(check_delete(&action)),
            OpRecord::CreateLink { .. } | OpRecord::DeleteLink { .. } => {
                Ok(ValidateCallbackResult::Invalid(NO_LINKS.into()))
            }
            _ => Ok(ValidateCallbackResult::Valid),
        },
        FlatOp::AgentActivity(agent_activity) => match agent_activity {
            OpActivity::CreateAgent { agent, action } => {
                let prev = action
                    .prev_action()
                    .ok_or_else(|| {
                        wasm_error!(WasmErrorInner::Guest("expected a prior action".into()))
                    })?
                    .clone();
                let previous_action = must_get_action(prev)?;
                match &previous_action.action().data {
                    ActionData::AgentValidationPkg(AgentValidationPkgData {
                        membrane_proof, ..
                    }) => validate_agent_joining(agent, membrane_proof),
                    _ => Ok(ValidateCallbackResult::Invalid(
                        "The previous action for a `CreateAgent` action must be an `AgentValidationPkg`"
                            .to_string(),
                    )),
                }
            }
            _ => Ok(ValidateCallbackResult::Valid),
        },
    }
}
