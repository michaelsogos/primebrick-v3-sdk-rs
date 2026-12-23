//! MFA step-up for microservice endpoints — rust port of the reference
//! contract measured by golden/route-mfa-stepup.
//!
//! The action-authorization token is minted by the BE and sent in the
//! `x-mfa-action-authorization` header. Single-use enforcement lives in the
//! BE (auth.mfa.consume, service lane) — this module verifies the chain
//! reaction to consume outcomes, never the consume itself.

use std::sync::Arc;

use futures_util::future::BoxFuture;
use primebrick_core::Value;

pub const MFA_ACTION_AUTH_HEADER: &str = "x-mfa-action-authorization";

/// Consume port — token, action, target_resource in; outcome Value or
/// transport failure out. Fixture-injected in the conformance harness; the
/// NATS correlation lane behind the default is a separate slice.
pub type MfaConsumeFn =
    Arc<dyn Fn(String, String, String) -> BoxFuture<'static, Result<Value, String>> + Send + Sync>;

/// Token missing/invalid/expired/used/wrong-action/wrong-user — all map to
/// the same response contract: 403 + mfa_step_up_required so the FE re-runs
/// the step-up dialog.
pub struct MfaStepUpRequired {
    pub internal_code: String,
    pub action: String,
    pub target_resource: String,
}

/// The BE consume route could not be reached — transient, NOT a denial.
pub struct MfaConsumeUnavailable {
    pub message: String,
}

pub enum MfaOutcome {
    Ok,
    Required(MfaStepUpRequired),
    Unavailable(MfaConsumeUnavailable),
}

/// Assert the request carries a valid, consumable action authorization for
/// `spec`, issued for `user`.
pub async fn assert_mfa_step_up(
    headers: &std::collections::HashMap<String, String>,
    action: &str,
    target_resource: &str,
    user: Option<&Value>,
    consume: &MfaConsumeFn,
) -> MfaOutcome {
    let required = |code: &str| {
        MfaOutcome::Required(MfaStepUpRequired {
            internal_code: code.to_string(),
            action: action.to_string(),
            target_resource: target_resource.to_string(),
        })
    };

    let token = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(MFA_ACTION_AUTH_HEADER))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if token.is_empty() {
        return required("MFA_STEP_UP_REQUIRED");
    }

    let result = match consume(token, action.to_string(), target_resource.to_string()).await {
        Ok(v) => v,
        Err(cause) => {
            return MfaOutcome::Unavailable(MfaConsumeUnavailable {
                message: format!("auth.mfa.consume unavailable: {cause}"),
            });
        }
    };

    let ok = result
        .as_object()
        .and_then(|o| o.get("ok"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !ok {
        let code = result
            .as_object()
            .and_then(|o| o.get("code"))
            .and_then(|v| v.as_str())
            .unwrap_or("MFA_STEP_UP_REQUIRED");
        return required(code);
    }

    // The token is bound to the user it was issued for — a valid token from
    // another session must not authorize this caller's action.
    let result_user = result
        .as_object()
        .and_then(|o| o.get("user_uuid"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let user_id = user
        .and_then(|u| u.as_object())
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if result_user != user_id {
        return required("MFA_ACTION_TOKEN_MISMATCH");
    }
    MfaOutcome::Ok
}
