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
#[allow(clippy::unsafe_derive_deserialize)] // Plain data fields only; `unsafe` is limited to `libc::geteuid()` in `current()`.
pub struct UserContext {
    /// Current OS username.
    pub username: String,
    /// OS User Identifier (UID on Unix / SID on Windows).
    pub user_id: String,
    /// Current process ID.
    pub process_id: u32,
}

impl UserContext {
    /// Query the current operating system environment to build the user context.
    #[must_use]
    pub fn current() -> Self {
        let username = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "anonymous".to_string());

        let process_id = std::process::id();

        // SAFETY: `libc::getuid` is a thread-safe POSIX syscall with no pointer arguments or failure modes.
        #[cfg(unix)]
        let user_id = unsafe { libc::getuid().to_string() };

        #[cfg(windows)]
        let user_id = username.clone();

        #[cfg(not(any(unix, windows)))]
        let user_id = "0".to_string();

        Self {
            username,
            user_id,
            process_id,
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
}
