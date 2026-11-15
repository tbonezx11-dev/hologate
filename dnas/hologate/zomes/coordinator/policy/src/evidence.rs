//! Evidence export: everything recorded about one request, in a form that
//! can be checked offline. Each record carries the exact signed action bytes
//! and entry bytes, so a reviewer can recompute both hashes and verify the
//! author's signature without trusting this node.

use crate::*;
use serde_json::{json, Value};

pub const EVIDENCE_FORMAT: &str = "hologate-evidence/v1";

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn to_json<T: Serialize>(value: &T) -> ExternResult<Value> {
    serde_json::to_value(value).map_err(|e| guest_err(format!("json: {e}")))
}

/// Human-readable view of an entry, with hashes, keys and signatures as hex.
fn entry_view(kind: &str, record: &Record) -> ExternResult<Value> {
    Ok(match kind {
        "PolicyMatrix" => {
            let e: PolicyMatrixEntry = entry_of(record)?;
            json!({ "matrix": to_json(&e.matrix)?, "approver_key": hex(&e.approver_key) })
        }
        "TaskMandate" => {
            let e: TaskMandateEntry = entry_of(record)?;
            let mut mandate = to_json(&e.mandate)?;
            mandate["agent_key"] = json!(hex(&e.mandate.agent_key));
            json!({ "mandate": mandate, "matrix": hex(e.matrix.get_raw_39()) })
        }
        "ActionRequest" => {
            let e: ActionRequest = entry_of(record)?;
            json!({
                "mandate": hex(e.mandate.get_raw_39()),
                "agent_key": hex(&e.agent_key),
                "kind": to_json(&e.kind)?,
                "nonce": hex(&e.nonce),
                "agent_sig": hex(&e.agent_sig.0),
            })
        }
        "ActionDecision" => {
            let e: ActionDecision = entry_of(record)?;
            json!({
                "request": hex(e.request.get_raw_39()),
                "mandate": hex(e.mandate.get_raw_39()),
                "matrix": hex(e.matrix.get_raw_39()),
                "tier": to_json(&e.tier)?,
                "outcome": to_json(&e.outcome)?,
                "spent_so_far": e.spent_so_far,
                "prev_decision": e.prev_decision.as_ref().map(|h| hex(h.get_raw_39())),
            })
        }
        "Countersign" => {
            let e: Countersign = entry_of(record)?;
            json!({
                "request": hex(e.request.get_raw_39()),
                "approver_sig": hex(&e.approver_sig.0),
            })
        }
        "ExecutionGrant" => {
            let e: ExecutionGrant = entry_of(record)?;
            json!({
                "decision": hex(e.decision.get_raw_39()),
                "countersign": e.countersign.as_ref().map(|h| hex(h.get_raw_39())),
            })
        }
        other => return Err(guest_err(format!("unknown evidence kind {other}"))),
    })
}

fn record_view(kind: &str, record: &Record) -> ExternResult<Value> {
    let action = record.action();
    let entry = record
        .entry()
        .as_option()
        .ok_or_else(|| guest_err("record has no entry"))?;
    let action_bytes = holochain_serialized_bytes::encode(action)
        .map_err(|e| guest_err(format!("encode action: {e:?}")))?;
    let entry_bytes = holochain_serialized_bytes::encode(entry)
        .map_err(|e| guest_err(format!("encode entry: {e:?}")))?;
    Ok(json!({
        "kind": kind,
        "action_hash": hex(record.action_address().get_raw_39()),
        "author": hex(action.author().get_raw_39()),
        "timestamp_us": action.timestamp().as_micros(),
        "action_seq": action.action_seq(),
        "prev_action": action.prev_action().map(|h| hex(h.get_raw_39())),
        "entry_hash": action.entry_hash().map(|h| hex(h.get_raw_39())),
        "signature": hex(&record.signature().0),
        "entry": entry_view(kind, record)?,
        // Exact bytes, for independent re-hashing and signature checks.
        "action_msgpack": hex(&action_bytes),
        "entry_msgpack": hex(&entry_bytes),
    }))
}

/// JSON evidence bundle for one decision: matrix, mandate, request, decision,
/// and the countersign and execution grant if they exist.
#[hdk_extern]
pub fn export_evidence(decision: ActionHash) -> ExternResult<String> {
    assert_principal()?;
    let decision_record = local_record(&decision, "decision")?;
    let decision_entry: ActionDecision = entry_of(&decision_record)?;
    let request_record = local_record(&decision_entry.request, "request")?;
    let request_entry: ActionRequest = entry_of(&request_record)?;
    let mandate_record = local_record(&request_entry.mandate, "mandate")?;
    let mandate_entry: TaskMandateEntry = entry_of(&mandate_record)?;

    let mut records = vec![record_view(
        "PolicyMatrix",
        &local_record(&mandate_entry.matrix, "matrix")?,
    )?];
    // The matrix the decision was judged under, if the principal had moved on.
    if decision_entry.matrix != mandate_entry.matrix {
        records.push(record_view(
            "PolicyMatrix",
            &local_record(&decision_entry.matrix, "matrix")?,
        )?);
    }
    records.push(record_view("TaskMandate", &mandate_record)?);
    records.push(record_view("ActionRequest", &request_record)?);
    records.push(record_view("ActionDecision", &decision_record)?);

    let mut executable = false;
    if let Some(grant_hash) = grant_for(&decision, &decision_entry)? {
        let grant_record = local_record(&grant_hash, "grant")?;
        let grant: ExecutionGrant = entry_of(&grant_record)?;
        if let Some(cs_hash) = &grant.countersign {
            records.push(record_view(
                "Countersign",
                &local_record(cs_hash, "countersign")?,
            )?);
        }
        records.push(record_view("ExecutionGrant", &grant_record)?);
        executable = true;
    }

    let bundle = json!({
        "format": EVIDENCE_FORMAT,
        "dna_hash": hex(dna_info()?.hash.get_raw_39()),
        "principal": hex(agent_info()?.agent_initial_pubkey.get_raw_39()),
        "request": hex(decision_entry.request.get_raw_39()),
        "decision": hex(decision.get_raw_39()),
        "executable": executable,
        "records": records,
        "how_to_verify": "For each record: action_hash is the Holochain hash of action_msgpack, \
entry_hash is the hash of entry_msgpack, and signature is the author's ed25519 signature over \
action_msgpack. Hashes are hex of the 39 raw bytes (3 type bytes, 32 hash bytes, 4 location bytes).",
    });
    serde_json::to_string_pretty(&bundle).map_err(|e| guest_err(format!("json: {e}")))
}
