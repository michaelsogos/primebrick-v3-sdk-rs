//! Session context propagation via tokio task-local storage — the faithful
//! port of `primebrick-v3-sdk/src/auth/session-context.ts`.
//!
//! Why this exists (mirror of the reference doc): passing the authenticated
//! actor through every dal method signature pollutes business APIs; the
//! task-local lets the auth middleware *implicitly* hand the session down to
//! any code running inside the same request future — the AsyncLocalStorage
//! semantics rust does not have natively, rebuilt on `tokio::task_local!`.
//!
//! Usage mirrors the reference exactly:
//!   - routers never call anything — the rpc router mirrors the resolved
//!     user into scope automatically (rpc_router dispatch wrap);
//!   - dal/services read `require_actor()` at write time through the
//!     injected supplier (entity_service actor contract);
//!   - non-HTTP code (seeds, jobs, migrations) wraps in `run_as_system`.

use std::future::Future;

tokio::task_local! {
    static SESSION: Session;
}

/// The session payload carried per request — mirror of the reference
/// `Session` interface (session-context.ts:36-83), same field semantics:
/// `actor` is the internal user uuid stamped into audit columns; the
/// literal `"system"` is reserved for non-HTTP execution paths and is only
/// ever set via `run_as_system`.
#[derive(Clone, Debug)]
pub struct Session {
    pub actor: String,
    pub roles: Vec<String>,
    pub idp_code: Option<String>,
    pub idp_org: Option<String>,
    pub idp_username: Option<String>,
    /// Flat permission set resolved for this actor — matching is the
    /// consumer's business, same contract as the reference; absence is
    /// unprivileged (fail-closed), never an escalation grant.
    pub permissions: Vec<String>,
    /// FE tab-session id from the `x-client-session` request header — the
    /// collaboration layer uses it to distinguish same-tab saves from
    /// foreign changes (reference semantics, carried for parity).
    pub client_session_id: Option<String>,
}

/// Run `f` with the given session attached to the current async chain —
/// mirror of `runWithSession`. Infrastructure code only: callers want the
/// router's automatic wrap or `run_as_system`.
pub async fn run_with_session<F: Future>(session: Session, f: F) -> F::Output {
    SESSION.scope(session, f).await
}

/// Read the current session, or None outside any scope — mirror of
/// `getSession()`.
pub fn get_session() -> Option<Session> {
    SESSION.try_with(|s| s.clone()).ok()
}

/// Read the current actor (uuid or "system") — mirror of `requireActor()`:
/// panics loud when no session is in scope, because that is a construction
/// bug (the reference throws), never a runtime user-facing condition.
pub fn require_actor() -> String {
    SESSION
        .try_with(|s| s.actor.clone())
        .unwrap_or_else(|_| {
            panic!(
                "require_actor() outside any session scope — the caller forgot run_as_system() \
                 or the code runs before the auth middleware (mirror of the session-context.ts throw)"
            )
        })
}

/// Run `f` stamped as the system actor — mirror of `runAsSystem()`: seeds,
/// migrations, jobs and every non-HTTP execution path. Roles/permissions
/// are empty by construction — ownership enforcement treats absence as
/// unprivileged, and system paths are privileged by WHERE they run, never
/// by what they carry.
pub async fn run_as_system<F: Future>(f: F) -> F::Output {
    let session = Session {
        actor: "system".to_string(),
        roles: Vec::new(),
        idp_code: None,
        idp_org: None,
        idp_username: None,
        permissions: Vec::new(),
        client_session_id: None,
    };
    run_with_session(session, f).await
}

/// Build the session from the resolved user object — the mirror of the
/// rpc-router.ts:811-823 literal: actor = user.id, roles/permissions the
/// flat arrays, idp facts optional, client session from the header.
pub fn session_from_user(
    user: &primebrick_core::Value,
    client_session_id: Option<String>,
) -> Session {
    let obj = user.as_object();
    let str_field = |key: &str| {
        obj.and_then(|o| o.get(key))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    };
    let arr_field = |key: &str| {
        obj.and_then(|o| o.get(key))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default()
    };
    Session {
        actor: str_field("id").unwrap_or_default(),
        roles: arr_field("roles"),
        idp_code: str_field("idp_code"),
        idp_org: str_field("idp_org"),
        idp_username: str_field("idp_username"),
        permissions: arr_field("permissions"),
        client_session_id,
    }
}
