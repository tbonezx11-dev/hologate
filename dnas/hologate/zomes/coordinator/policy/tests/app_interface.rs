//! The AI agent reaching the conductor the way it will in Phase 2: over the
//! app WebSocket, with each zome call signed by the agent's own key.
//!
//! The other integration tests call the conductor in-process, which runs the
//! real capability check but skips the signature on the zome call itself.
//! This test covers that signature.

mod common;
use common::*;

use ed25519_dalek::{Signer, SigningKey};
use holochain::conductor::api::{AppRequest, AppResponse, ZomeCallParamsSigned};
use holochain::prelude::*;
use holochain::sweettest::WsPollRecv;
use holochain_websocket::WebsocketSender;
use policy::DecisionView;
use policy_integrity::hologate_policy::Outcome;

/// Build a zome call with `provenance`, sign it with `signer`, and send it.
async fn ws_call<I: serde::Serialize + std::fmt::Debug>(
    tx: &WebsocketSender,
    gate: &Gate,
    provenance: &AgentPubKey,
    signer: &SigningKey,
    cap_secret: Option<CapSecret>,
    fn_name: &str,
    payload: I,
) -> Result<ExternIO, String> {
    let params = ZomeCallParams {
        provenance: provenance.clone(),
        cell_id: gate.zome.cell_id().clone(),
        zome_name: gate.zome.name().clone(),
        fn_name: fn_name.into(),
        cap_secret,
        payload: ExternIO::encode(payload).unwrap(),
        nonce: Nonce256Bits::from(rand::random::<[u8; 32]>()),
        expires_at: Timestamp::from_micros(now_us() + 5 * 60 * 1_000_000),
    };
    let (bytes, hash) = params.serialize_and_hash().unwrap();
    let signature = Signature(signer.sign(&hash).to_bytes());
    let signed = ZomeCallParamsSigned::new(bytes, signature);
    let response: AppResponse = tx
        .request(AppRequest::CallZome(Box::new(signed)))
        .await
        .map_err(|e| format!("{e:?}"))?;
    match response {
        AppResponse::ZomeCalled(io) => Ok(*io),
        other => Err(format!("{other:?}")),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn h05_agent_calls_are_signed_over_the_app_websocket() {
    let gate = Gate::start(false).await;
    let mandate = gate.standard_mandate().await;
    let (tx, _poll): (WebsocketSender, WsPollRecv) =
        gate.conductor.app_ws_client::<AppResponse>("hologate".into()).await;

    // The agent, signing its zome call with its own key, gets a decision.
    let request = gate.signed_request(&gate.agent, &mandate, spend(8_900));
    let io = ws_call(
        &tx,
        &gate,
        &gate.agent_pubkey,
        &gate.agent,
        Some(gate.cap_secret),
        "request_action",
        request,
    )
    .await
    .expect("signed agent call should succeed");
    let view: DecisionView = io.decode().unwrap();
    assert_eq!(view.outcome, Outcome::Allowed);
    assert!(view.grant.is_some());

    // The same call "from the agent" but signed by someone else's key is
    // refused by the conductor, even with the right cap secret.
    let impostor = new_key();
    let request = gate.signed_request(&gate.agent, &mandate, spend(100));
    let err = ws_call(
        &tx,
        &gate,
        &gate.agent_pubkey,
        &impostor,
        Some(gate.cap_secret),
        "request_action",
        request.clone(),
    )
    .await
    .unwrap_err();
    println!("zome call signed by the wrong key -> {}", redact(&err));
    assert_contains(&err, "ZomeCallAuthenticationFailed");

    // An impostor signing honestly as itself, holding the stolen secret, is
    // refused by the capability check (the grant is assigned to the agent).
    let err = ws_call(
        &tx,
        &gate,
        &as_agent(&impostor),
        &impostor,
        Some(gate.cap_secret),
        "request_action",
        request.clone(),
    )
    .await
    .unwrap_err();
    println!("stolen secret, different key -> {}", redact(&err));
    assert_contains(&err, "Unauthorized");

    // The agent, correctly signed, still cannot call a principal function.
    let err = ws_call(
        &tx,
        &gate,
        &gate.agent_pubkey,
        &gate.agent,
        Some(gate.cap_secret),
        "revoke_mandate",
        mandate.clone(),
    )
    .await
    .unwrap_err();
    println!("agent -> revoke_mandate over WebSocket -> {}", redact(&err));
    assert_contains(&err, "Unauthorized");

    // None of the refused calls left anything behind: the next request sees
    // only the first $89.
    let next = gate.request(&mandate, spend(100)).await;
    assert_eq!(next.spent_so_far, 8_900);
}

/// Conductor errors echo the cap secret; keep it out of test output.
fn redact(err: &str) -> String {
    let head: String = err.chars().take(60).collect();
    format!("{head}... (truncated)")
}
