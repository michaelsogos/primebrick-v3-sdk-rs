//! Framework-agnostic RBAC evaluation — rust port of the fabric
//! route-auth-rbac contract.
//!
//! The ordering IS the contract measured by golden/route-auth-rbac:
//!   1. sentinel `_public` → always allowed
//!   2. sentinel `_authenticated_user` in required → allowed when a user exists
//!      (the check runs after auth resolution — a user always exists here on
//!      user routes; on the wire the sentinel means "any authenticated
//!      identity passes")
//!   3. is_admin bypass — total, before everything below
//!   4. is_system bypass — total
//!   5. sentinel `_authenticated_admin` in required → denied for non-admins
//!      (after the bypasses)
//!   6. sentinels filtered out; empty remainder → allowed
//!   7. mode any: missing = ALL real perms; mode all: missing = only the
//!      ungranted ones

pub const PERMISSION_PUBLIC: &str = "_public";
pub const PERMISSION_AUTHENTICATED_USER: &str = "_authenticated_user";
pub const PERMISSION_AUTHENTICATED_ADMIN: &str = "_authenticated_admin";

fn is_sentinel(p: &str) -> bool {
    matches!(
        p,
        PERMISSION_PUBLIC | PERMISSION_AUTHENTICATED_USER | PERMISSION_AUTHENTICATED_ADMIN
    )
}

/// `*` matches any sequence — the reference wildcard semantics. The pattern
/// is regex-escaped first, then the escaped star becomes `.*`; anchored.
fn matches_wildcard(pattern: &str, permission: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == permission;
    }
    let mut regex = String::from("^");
    for (i, part) in pattern.split('*').enumerate() {
        if i > 0 {
            regex.push_str(".*");
        }
        regex.push_str(&regex::escape(part));
    }
    regex.push('$');
    regex::Regex::new(&regex)
        .map(|r| r.is_match(permission))
        .unwrap_or(false)
}

/// Exact match first (fast path), then wildcard patterns — the USER
/// permissions may carry wildcards, the required never does.
pub fn is_permission_granted(user_permissions: &[String], required_permission: &str) -> bool {
    if user_permissions.iter().any(|p| p == required_permission) {
        return true;
    }
    user_permissions
        .iter()
        .any(|p| p.contains('*') && matches_wildcard(p, required_permission))
}

pub struct RbacResult {
    pub allowed: bool,
    pub missing: Vec<String>,
}

fn user_flag(user: &primebrick_core::Value, key: &str) -> bool {
    user.as_object()
        .and_then(|o| o.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn user_permissions(user: &primebrick_core::Value) -> Vec<String> {
    user.as_object()
        .and_then(|o| o.get("permissions"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Evaluate RBAC for a user against required permissions — the exact
/// ordered semantics of the reference.
pub fn check_rbac(
    user: &primebrick_core::Value,
    required_permissions: &[String],
    mode: &str,
) -> RbacResult {
    if required_permissions.iter().any(|p| p == PERMISSION_PUBLIC) {
        return RbacResult {
            allowed: true,
            missing: vec![],
        };
    }
    if required_permissions
        .iter()
        .any(|p| p == PERMISSION_AUTHENTICATED_USER)
    {
        return RbacResult {
            allowed: true,
            missing: vec![],
        };
    }
    if user_flag(user, "is_admin") || user_flag(user, "is_system") {
        return RbacResult {
            allowed: true,
            missing: vec![],
        };
    }
    if required_permissions
        .iter()
        .any(|p| p == PERMISSION_AUTHENTICATED_ADMIN)
    {
        return RbacResult {
            allowed: false,
            missing: vec![],
        };
    }

    let real_perms: Vec<&String> = required_permissions
        .iter()
        .filter(|p| !is_sentinel(p))
        .collect();
    if real_perms.is_empty() {
        return RbacResult {
            allowed: true,
            missing: vec![],
        };
    }

    let user_perms = user_permissions(user);
    if mode == "all" {
        let missing: Vec<String> = real_perms
            .iter()
            .filter(|p| !is_permission_granted(&user_perms, p))
            .map(|p| p.to_string())
            .collect();
        return RbacResult {
            allowed: missing.is_empty(),
            missing,
        };
    }

    let passes = real_perms
        .iter()
        .any(|p| is_permission_granted(&user_perms, p));
    RbacResult {
        allowed: passes,
        missing: if passes {
            vec![]
        } else {
            real_perms.iter().map(|p| p.to_string()).collect()
        },
    }
}

/// Thrown when the RBAC check fails — message carries the missing list,
/// the wire body never does.
pub fn enforce_rbac(
    user: &primebrick_core::Value,
    required_permissions: &[String],
    mode: &str,
) -> Result<(), crate::rpc_router::RouterError> {
    let result = check_rbac(user, required_permissions, mode);
    if result.allowed {
        Ok(())
    } else {
        Err(crate::rpc_router::RouterError::RbacDenied {
            missing: result.missing,
        })
    }
}
