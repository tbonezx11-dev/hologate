//! Shared Sweettest harness. Fake data only. Every key is generated at test
//! time and lives only in memory.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use holochain::prelude::*;
use holochain::sweettest::*;
use policy::{CountersignInput, DecisionView};
use policy_integrity::hologate_policy::{
    canonical_request_bytes, ActionKind, Cents, FieldClass, PolicyMatrix, TaskMandate,
};
use policy_integrity::{ActionRequest, PolicyMatrixEntry, TaskMandateEntry};
use std::path::PathBuf;

/// Input of the test-only `debug_decide` function (mirrors the type in the
/// coordinator's `bypass` module, which exists only in the bypass build).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct DebugDecide {
    pub request: ActionRequest,
    pub override_prev: bool,
    pub prev_decision: Option<ActionHash>,
    pub spent_so_far: Option<Cents>,
    pub matrix: Option<ActionHash>,
    pub force: Option<(policy_integrity::hologate_policy::Tier, policy_integrity::hologate_policy::Outcome)>,
}

pub const HOUR_US: i64 = 3_600_000_000;

pub fn new_key() -> SigningKey {
    SigningKey::from_bytes(&rand::random::<[u8; 32]>())
}

pub fn pub32(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

pub fn as_agent(key: &SigningKey) -> AgentPubKey {
    AgentPubKey::from_raw_32(pub32(key).to_vec())
}

pub fn now_us() -> i64 {
    Timestamp::now().as_micros()
}

fn dna_path(bypass: bool) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    if bypass {
        root.join("workdir-bypass/hologate_bypass.dna")
    } else {
        root.join("workdir/hologate.dna")
    }
}

/// One conductor, one principal cell, one AI agent with a cap grant.
pub struct Gate {
    pub conductor: SweetConductor,
    pub zome: SweetZome,
    pub principal: AgentPubKey,
    /// The AI agent's request-signing key. Never the principal's key.
    pub agent: SigningKey,
    pub agent_pubkey: AgentPubKey,
    pub cap_secret: CapSecret,
    /// The human's countersigning key.
    pub approver: SigningKey,
    pub matrix: ActionHash,
    /// The most recent matrix set through `set_matrix`.
    pub latest_matrix: std::sync::Mutex<ActionHash>,
}

impl Gate {
    pub async fn start(bypass: bool) -> Gate {
        Self::start_with_matrix(bypass, PolicyMatrix::default_at(1)).await
    }

    pub async fn start_with_matrix(bypass: bool, matrix: PolicyMatrix) -> Gate {
        let path = dna_path(bypass);
        let dna = SweetDnaFile::from_bundle(&path)
            .await
            .unwrap_or_else(|e| panic!("load {path:?} (run `npm run test` to build it): {e:?}"));
        let mut conductor = SweetConductor::standard().await;
        let app = conductor.setup_app("hologate", &[dna]).await.unwrap();
        let principal = app.agent().clone();
        let (cell,) = app.into_tuple();
        let zome = cell.zome("policy");

        let agent = new_key();
        let agent_pubkey = as_agent(&agent);
        let approver = new_key();

        let matrix: ActionHash = conductor
            .call(
                &zome,
                "set_policy_matrix",
                PolicyMatrixEntry {
                    matrix,
                    approver_key: pub32(&approver),
                },
            )
            .await;
        let cap_secret: CapSecret = conductor.call(&zome, "grant_agent", agent_pubkey.clone()).await;

        Gate {
            conductor,
            zome,
            principal,
            agent,
            agent_pubkey,
            cap_secret,
            approver,
            latest_matrix: std::sync::Mutex::new(matrix.clone()),
            matrix,
        }
    }

    /// The standard test mandate: one fake airline, $150 per purchase, $200 total.
    pub fn mandate(&self) -> TaskMandate {
        let now = now_us();
        TaskMandate {
            agent_key: pub32(&self.agent),
            purpose: "Book test flight TEST-A to TEST-B".into(),
            allowed_merchants: vec!["test-air".into()],
            allowed_mccs: vec!["4511".into()],
            allowed_fields: vec![FieldClass::Phone, FieldClass::GovId, FieldClass::RawCardNumber],
            max_per_tx: 15_000,
            max_total: 20_000,
            currency: "usd".into(),
            refundable_only: true,
            not_before_us: now - HOUR_US,
            expires_at_us: now + HOUR_US,
            policy_version: 1,
        }
    }

    pub async fn try_create_mandate(&self, mandate: TaskMandate) -> Result<ActionHash, String> {
        self.conductor
            .call_fallible(
                &self.zome,
                "create_mandate",
                TaskMandateEntry {
                    mandate,
                    matrix: self.matrix.clone(),
                },
            )
            .await
            .map_err(|e| format!("{e:?}"))
    }

    pub async fn create_mandate_under(&self, matrix: &ActionHash, mandate: TaskMandate) -> ActionHash {
        self.conductor
            .call(
                &self.zome,
                "create_mandate",
                TaskMandateEntry {
                    mandate,
                    matrix: matrix.clone(),
                },
            )
            .await
    }

    pub async fn latest_matrix(&self) -> ActionHash {
        self.latest_matrix.lock().unwrap().clone()
    }

    pub async fn create_mandate(&self, mandate: TaskMandate) -> ActionHash {
        self.try_create_mandate(mandate).await.unwrap()
    }

    pub async fn standard_mandate(&self) -> ActionHash {
        self.create_mandate(self.mandate()).await
    }

    /// Build a request signed by `signer`, claiming `signer`'s public key.
    pub fn signed_request(&self, signer: &SigningKey, mandate: &ActionHash, kind: ActionKind) -> ActionRequest {
        let nonce: [u8; 16] = rand::random();
        self.signed_request_with_nonce(signer, mandate, kind, nonce)
    }

    pub fn signed_request_with_nonce(
        &self,
        signer: &SigningKey,
        mandate: &ActionHash,
        kind: ActionKind,
        nonce: [u8; 16],
    ) -> ActionRequest {
        let agent_key = pub32(signer);
        let bytes = canonical_request_bytes(mandate.get_raw_39(), &agent_key, &kind, &nonce);
        ActionRequest {
            mandate: mandate.clone(),
            agent_key,
            kind,
            nonce,
            agent_sig: Signature(signer.sign(&bytes).to_bytes()),
        }
    }

    /// Call `request_action` the way the AI agent does: with its own
    /// provenance and cap secret, not as the principal.
    pub async fn submit(&self, request: ActionRequest) -> Result<DecisionView, String> {
        self.conductor
            .call_from_fallible(
                &self.agent_pubkey,
                Some(self.cap_secret),
                &self.zome,
                "request_action",
                request,
            )
            .await
            .map_err(|e| format!("{e:?}"))
    }

    /// Sign with the agent key and submit through the cap grant.
    pub async fn request(&self, mandate: &ActionHash, kind: ActionKind) -> DecisionView {
        self.submit(self.signed_request(&self.agent, mandate, kind))
            .await
            .unwrap()
    }

    pub async fn get_decision(&self, decision: &ActionHash) -> Option<DecisionView> {
        self.conductor
            .call_from(
                &self.agent_pubkey,
                Some(self.cap_secret),
                &self.zome,
                "get_decision",
                decision.clone(),
            )
            .await
    }

    /// Countersign a parked decision: `key` signs the request's hash.
    pub async fn countersign_with(&self, key: &SigningKey, view: &DecisionView) -> Result<DecisionView, String> {
        self.conductor
            .call_fallible(
                &self.zome,
                "countersign",
                CountersignInput {
                    decision: view.decision.clone(),
                    approver_sig: Signature(key.sign(view.request.get_raw_39()).to_bytes()),
                },
            )
            .await
            .map_err(|e| format!("{e:?}"))
    }

    /// Set the principal's next policy matrix (same approver key).
    pub async fn set_matrix(&self, matrix: PolicyMatrix) -> ActionHash {
        let hash: ActionHash = self
            .conductor
            .call(
                &self.zome,
                "set_policy_matrix",
                PolicyMatrixEntry {
                    matrix,
                    approver_key: pub32(&self.approver),
                },
            )
            .await;
        *self.latest_matrix.lock().unwrap() = hash.clone();
        hash
    }

    /// A call to the test-only cheating coordinator.
    pub async fn cheat(&self, input: DebugDecide) -> Result<DecisionView, String> {
        self.conductor
            .call_fallible(&self.zome, "debug_decide", input)
            .await
            .map_err(|e| format!("{e:?}"))
    }

    /// A call made as the principal that is expected to fail.
    pub async fn principal_call_err<I>(&self, fn_name: &str, payload: I) -> String
    where
        I: serde::Serialize + std::fmt::Debug,
    {
        let result: Result<ActionHash, _> = self.conductor.call_fallible(&self.zome, fn_name, payload).await;
        format!("{:?}", result.expect_err("call should have been refused"))
    }
}

pub fn spend(amount: Cents) -> ActionKind {
    spend_at(amount, "test-air", true)
}

pub fn spend_at(amount: Cents, merchant: &str, refundable: bool) -> ActionKind {
    ActionKind::Spend {
        amount,
        currency: "usd".into(),
        merchant: merchant.into(),
        mcc: "4511".into(),
        refundable,
    }
}

pub fn read(field: FieldClass) -> ActionKind {
    ActionKind::DataAccess { field }
}

#[track_caller]
pub fn assert_contains(haystack: &str, needle: &str) {
    assert!(
        haystack.contains(needle),
        "expected error to contain {needle:?}, got: {haystack}"
    );
}
