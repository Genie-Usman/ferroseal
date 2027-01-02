//! Local Policy Evaluation & Access Control Engine (Deny-by-Default).

use serde::{Deserialize, Serialize};

/// Action defined in an access control rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    /// Permit access.
    Allow,
    /// Explicitly deny access.
    Deny,
}

/// A policy evaluation rule binding a user pattern to a key identifier pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Target username pattern (e.g. "admin", "alice", "*").
    pub username_pattern: String,
    /// Target key identifier pattern (e.g. "master-key-*", "*").
    pub key_id_pattern: String,
    /// Action to take on match.
    pub action: PolicyAction,
}

impl PolicyRule {
    /// Create a new policy rule.
    #[must_use]
    pub fn new(
        username: impl Into<String>,
        key_id: impl Into<String>,
        action: PolicyAction,
    ) -> Self {
        Self {
            username_pattern: username.into(),
            key_id_pattern: key_id.into(),
            action,
        }
    }

    /// Check if this rule matches the given user and key ID.
    #[must_use]
    pub fn matches(&self, username: &str, key_id: &str) -> bool {
        let user_match = self.username_pattern == "*" || self.username_pattern == username;
        let key_match = self.key_id_pattern == "*"
            || self.key_id_pattern == key_id
            || (self.key_id_pattern.ends_with('*')
                && key_id.starts_with(self.key_id_pattern.trim_end_matches('*')));
        user_match && key_match
    }
}

/// OS User session and process context for local access control decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::unsafe_derive_deserialize)] // Plain data fields only; `unsafe` is limited to OS user-identity queries in `current()`.
pub struct UserContext {
    /// Kernel-authoritative OS username (never sourced from spoofable environment variables).
    pub username: String,
    /// OS User Identifier (effective UID on Unix / OS username on Windows).
    pub user_id: String,
    /// Current process ID.
    pub process_id: u32,
}

#[cfg(unix)]
fn query_os_identity() -> (String, String) {
    use std::ffi::CStr;
    // SAFETY: `libc::geteuid` is a thread-safe POSIX syscall with no pointer arguments or failure modes.
    let euid = unsafe { libc::geteuid() };
    let user_id = euid.to_string();

    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: `pwd` and `buf` are valid writable buffers owned by this frame; `getpwuid_r` writes
    // a pointer into `result` referencing `pwd` on success (0) and leaves it null if not found.
    let rc = unsafe {
        libc::getpwuid_r(
            euid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        // SAFETY: `result` is non-null and `getpwuid_r` initialized `pwd`, with `pw_name` pointing
        // to a NUL-terminated string inside `buf`.
        let name_ptr = unsafe { (*result).pw_name };
        if !name_ptr.is_null() {
            // SAFETY: `pw_name` is a valid NUL-terminated C string inside `buf`.
            if let Ok(name) = unsafe { CStr::from_ptr(name_ptr) }.to_str() {
                if !name.is_empty() {
                    return (name.to_string(), user_id);
                }
            }
        }
    }

    (format!("uid:{euid}"), user_id)
}

#[cfg(windows)]
fn query_os_identity() -> (String, String) {
    use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

    let mut buf = [0u16; 257];
    let mut len: u32 = u32::try_from(buf.len()).unwrap_or(257);
    // SAFETY: `buf` has length `len` UTF-16 code units; `GetUserNameW` writes the NUL-terminated
    // process token username from Win32 `advapi32` (independent of `$USERNAME`).
    let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &raw mut len) };
    if ok != 0 && len > 1 {
        let count = (len as usize).saturating_sub(1).min(buf.len());
        let name = String::from_utf16_lossy(&buf[..count]);
        if !name.is_empty() {
            return (name.clone(), name);
        }
    }

    ("anonymous".to_string(), "anonymous".to_string())
}

#[cfg(not(any(unix, windows)))]
fn query_os_identity() -> (String, String) {
    ("anonymous".to_string(), "0".to_string())
}

impl UserContext {
    /// Query the operating system kernel/token API to build an unspoofable user context.
    ///
    /// Never trusts `$USER` or `$USERNAME` environment variables.
    #[must_use]
    pub fn current() -> Self {
        let (username, user_id) = query_os_identity();
        Self {
            username,
            user_id,
            process_id: std::process::id(),
        }
    }
}

/// Policy evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDecision {
    /// Access granted by explicit policy.
    Allowed,
    /// Access denied by explicit deny rule.
    ExplicitDeny,
    /// Access denied by default (no matching allow rule).
    DefaultDeny,
}

impl PolicyDecision {
    /// Whether access is permitted.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Local Access Control Policy Engine implementing deny-by-default semantics (§6.4).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalPolicyEngine {
    rules: Vec<PolicyRule>,
}

impl LocalPolicyEngine {
    /// Create a new policy engine with no rules (strictly denies everything).
    #[must_use]
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Add an access control rule to the engine.
    pub fn add_rule(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
    }

    /// Evaluate access for a given user context and key identifier.
    #[must_use]
    pub fn evaluate(&self, context: &UserContext, key_id: &str) -> PolicyDecision {
        let mut allowed = false;

        for rule in &self.rules {
            if rule.matches(&context.username, key_id) {
                match rule.action {
                    PolicyAction::Deny => return PolicyDecision::ExplicitDeny,
                    PolicyAction::Allow => allowed = true,
                }
            }
        }

        if allowed {
            PolicyDecision::Allowed
        } else {
            PolicyDecision::DefaultDeny
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_engine_deny_by_default() {
        let engine = LocalPolicyEngine::new();
        let ctx = UserContext {
            username: "bob".into(),
            user_id: "1001".into(),
            process_id: 1234,
        };

        assert_eq!(
            engine.evaluate(&ctx, "secret-key-1"),
            PolicyDecision::DefaultDeny
        );
        assert!(!engine.evaluate(&ctx, "secret-key-1").is_allowed());
    }

    #[test]
    fn test_policy_engine_allow_and_deny_precedence() {
        let mut engine = LocalPolicyEngine::new();
        engine.add_rule(PolicyRule::new("alice", "keys/*", PolicyAction::Allow));
        engine.add_rule(PolicyRule::new(
            "alice",
            "keys/restricted",
            PolicyAction::Deny,
        ));

        let alice_ctx = UserContext {
            username: "alice".into(),
            user_id: "1000".into(),
            process_id: 5678,
        };

        // Allowed on wildcard
        assert_eq!(
            engine.evaluate(&alice_ctx, "keys/general"),
            PolicyDecision::Allowed
        );
        assert!(engine.evaluate(&alice_ctx, "keys/general").is_allowed());

        // Explicit Deny takes precedence
        assert_eq!(
            engine.evaluate(&alice_ctx, "keys/restricted"),
            PolicyDecision::ExplicitDeny
        );
        assert!(!engine.evaluate(&alice_ctx, "keys/restricted").is_allowed());
    }

    #[test]
    fn test_user_context_current_resolves_os_identity() {
        let ctx = UserContext::current();
        assert_ne!(ctx.username, "");
        assert_ne!(ctx.user_id, "");
        assert_eq!(ctx.process_id, std::process::id());
    }
}
