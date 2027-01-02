//! Tamper-evident Audit Logging with cryptographic SHA-256 hash chaining.

use chrono::Utc;
use ferroseal_core::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// Types of audited cryptographic key operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditAction {
    /// Wrapping a Data Encryption Key.
    KeyWrap,
    /// Unwrapping a Data Encryption Key.
    KeyUnwrap,
    /// Rotating a Key Encryption Key.
    KeyRotate,
    /// Evaluating local access control policy.
    PolicyCheck,
}

/// Outcome status of an audited key operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStatus {
    /// Operation succeeded.
    Success,
    /// Operation denied by policy.
    Denied,
    /// Operation failed due to cryptographic or authentication error.
    Failure,
}

/// A tamper-evident structured audit record chained via SHA-256 hashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Monotonically increasing sequence number.
    pub sequence: u64,
    /// RFC 3339 UTC timestamp.
    pub timestamp: String,
    /// OS username of the invoking process.
    pub user: String,
    /// Process ID.
    pub process_id: u32,
    /// Key identifier or fingerprint.
    pub key_id: String,
    /// Audited action.
    pub action: AuditAction,
    /// Result status.
    pub status: AuditStatus,
    /// SHA-256 hash of the preceding audit record ("GENESIS" for the first entry).
    pub previous_hash: String,
    /// SHA-256 hash binding all fields and `previous_hash`.
    pub entry_hash: String,
}

impl AuditEvent {
    /// Calculate the SHA-256 integrity hash of this record.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        sequence: u64,
        timestamp: &str,
        user: &str,
        process_id: u32,
        key_id: &str,
        action: AuditAction,
        status: AuditStatus,
        previous_hash: &str,
    ) -> String {
        fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }

        let mut hasher = Sha256::new();
        hasher.update(sequence.to_be_bytes());
        update_len_prefixed(&mut hasher, timestamp.as_bytes());
        update_len_prefixed(&mut hasher, user.as_bytes());
        hasher.update(process_id.to_be_bytes());
        update_len_prefixed(&mut hasher, key_id.as_bytes());
        let action_str = format!("{action:?}");
        update_len_prefixed(&mut hasher, action_str.as_bytes());
        let status_str = format!("{status:?}");
        update_len_prefixed(&mut hasher, status_str.as_bytes());
        update_len_prefixed(&mut hasher, previous_hash.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Format the audit record as a JSON string.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Format the audit record according to the `ArcSight` Common Event Format (CEF).
    #[must_use]
    pub fn to_cef(&self) -> String {
        fn sanitize_cef_ext(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '=' => out.push_str("\\="),
                    '|' => out.push_str("\\|"),
                    '\r' | '\n' | '\0' => out.push(' '),
                    c if c.is_control() => out.push(' '),
                    c => out.push(c),
                }
            }
            out
        }

        let severity = match self.status {
            AuditStatus::Success => 3,
            AuditStatus::Denied => 7,
            AuditStatus::Failure => 8,
        };

        format!(
            "CEF:0|FerroSeal|ferroseal|{}|{:?}|Key Operation {:?}|{}|suser={} spid={} cs1Label=KeyID cs1={} cs2Label=EntryHash cs2={} cs3Label=PrevHash cs3={} msg={}",
            env!("CARGO_PKG_VERSION"),
            self.action,
            self.status,
            severity,
            sanitize_cef_ext(&self.user),
            self.process_id,
            sanitize_cef_ext(&self.key_id),
            sanitize_cef_ext(&self.entry_hash),
            sanitize_cef_ext(&self.previous_hash),
            sanitize_cef_ext(&self.timestamp)
        )
    }

    /// Format the audit record according to RFC 5424 Syslog standard.
    #[must_use]
    pub fn to_syslog(&self) -> String {
        fn sanitize_sd_param(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    ']' => out.push_str("\\]"),
                    '\r' | '\n' | '\0' => out.push(' '),
                    c if c.is_control() => out.push(' '),
                    c => out.push(c),
                }
            }
            out
        }

        let ts = sanitize_sd_param(&self.timestamp).replace(' ', "_");
        format!(
            "<134>1 {} localhost ferroseal {} ID{} [audit@ferroseal user=\"{}\" key=\"{}\" action=\"{:?}\" status=\"{:?}\" hash=\"{}\" prev=\"{}\"] Cryptographic audit event",
            ts,
            self.process_id,
            self.sequence,
            sanitize_sd_param(&self.user),
            sanitize_sd_param(&self.key_id),
            self.action,
            self.status,
            sanitize_sd_param(&self.entry_hash),
            sanitize_sd_param(&self.previous_hash)
        )
    }
}

/// Audit logger maintaining a tamper-evident SHA-256 hash chain of key access events.
#[derive(Debug, Clone, Default)]
pub struct AuditLogger {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl AuditLogger {
    /// Create a new audit logger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Record a key access event and append it to the tamper-evident chain.
    #[allow(clippy::must_use_candidate)]
    pub fn record(
        &self,
        user: &str,
        process_id: u32,
        key_id: &str,
        action: AuditAction,
        status: AuditStatus,
    ) -> AuditEvent {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sequence = events.len() as u64;
        let timestamp = Utc::now().to_rfc3339();

        let previous_hash = events
            .last()
            .map_or_else(|| "GENESIS_ROOT".to_string(), |e| e.entry_hash.clone());

        let entry_hash = AuditEvent::compute_hash(
            sequence,
            &timestamp,
            user,
            process_id,
            key_id,
            action,
            status,
            &previous_hash,
        );

        let event = AuditEvent {
            sequence,
            timestamp,
            user: user.to_string(),
            process_id,
            key_id: key_id.to_string(),
            action,
            status,
            previous_hash,
            entry_hash,
        };

        events.push(event.clone());
        event
    }

    /// Retrieve all recorded audit events.
    #[must_use]
    pub fn entries(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Verify the complete cryptographic integrity of the audit hash chain.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if any record has been modified, removed, or inserted,
    /// or `CoreError::CryptoError` if the internal audit log lock is poisoned.
    pub fn verify_integrity(&self) -> Result<()> {
        let events = self
            .events
            .lock()
            .map_err(|_| CoreError::CryptoError("AuditLogger mutex poisoned".into()))?;
        let mut expected_prev_hash = "GENESIS_ROOT".to_string();

        for (idx, event) in events.iter().enumerate() {
            if event.sequence != idx as u64 {
                return Err(CoreError::AuthFailure);
            }
            if event.previous_hash != expected_prev_hash {
                return Err(CoreError::AuthFailure);
            }

            let computed = AuditEvent::compute_hash(
                event.sequence,
                &event.timestamp,
                &event.user,
                event.process_id,
                &event.key_id,
                event.action,
                event.status,
                &event.previous_hash,
            );

            if computed != event.entry_hash {
                return Err(CoreError::AuthFailure);
            }

            expected_prev_hash.clone_from(&event.entry_hash);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_logger_hash_chain_verification() {
        let logger = AuditLogger::new();

        logger.record(
            "alice",
            100,
            "key-01",
            AuditAction::KeyWrap,
            AuditStatus::Success,
        );
        logger.record(
            "bob",
            101,
            "key-02",
            AuditAction::KeyUnwrap,
            AuditStatus::Denied,
        );
        logger.record(
            "admin",
            102,
            "key-01",
            AuditAction::KeyRotate,
            AuditStatus::Success,
        );

        assert_eq!(logger.entries().len(), 3);
        assert!(logger.verify_integrity().is_ok());
    }

    #[test]
    fn test_audit_logger_detects_tampering() {
        let logger = AuditLogger::new();
        logger.record(
            "alice",
            100,
            "key-01",
            AuditAction::KeyWrap,
            AuditStatus::Success,
        );
        logger.record(
            "bob",
            101,
            "key-02",
            AuditAction::KeyUnwrap,
            AuditStatus::Success,
        );

        // Tamper with record 0
        {
            let mut events = logger.events.lock().unwrap();
            events[0].user = "attacker".to_string();
        }

        assert!(logger.verify_integrity().is_err());
    }

    #[test]
    fn test_audit_cef_and_syslog_neutralize_log_injection() {
        let logger = AuditLogger::new();
        let ev = logger.record(
            "alice\r\nforged|field=1\" ]",
            42,
            "key=evil\n|\" ]",
            AuditAction::KeyUnwrap,
            AuditStatus::Denied,
        );

        let cef = ev.to_cef();
        assert!(!cef.contains('\r') && !cef.contains('\n'));
        assert!(cef.contains(r"suser=alice  forged\|field\=1"));
        assert!(cef.contains(r"cs1=key\=evil \|"));

        let syslog = ev.to_syslog();
        assert!(!syslog.contains('\r') && !syslog.contains('\n'));
        assert!(syslog.contains(r#"user="alice  forged|field=1\" \]""#));
        assert!(syslog.contains(r#"key="key=evil |\" \]""#));
    }
}
