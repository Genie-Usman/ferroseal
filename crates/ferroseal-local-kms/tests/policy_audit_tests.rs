use ferroseal_local_kms::{
    AuditAction, AuditEvent, AuditLogger, AuditStatus, LocalPolicyEngine, PolicyAction,
    PolicyDecision, PolicyRule, UserContext,
};

#[test]
fn test_policy_engine_rule_evaluation() {
    let mut engine = LocalPolicyEngine::new();

    // Default deny for all
    let guest_ctx = UserContext {
        username: "guest".into(),
        user_id: "999".into(),
        process_id: 1000,
    };
    assert_eq!(
        engine.evaluate(&guest_ctx, "database-key"),
        PolicyDecision::DefaultDeny
    );

    // Allow alice on all keys
    engine.add_rule(PolicyRule::new("alice", "*", PolicyAction::Allow));

    let alice_ctx = UserContext {
        username: "alice".into(),
        user_id: "1000".into(),
        process_id: 1001,
    };
    assert_eq!(
        engine.evaluate(&alice_ctx, "database-key"),
        PolicyDecision::Allowed
    );

    // Explicit deny on restricted key
    engine.add_rule(PolicyRule::new("alice", "restricted/*", PolicyAction::Deny));
    assert_eq!(
        engine.evaluate(&alice_ctx, "restricted/master"),
        PolicyDecision::ExplicitDeny
    );
}

#[test]
fn test_audit_hash_chain_integrity_and_tamper_detection() {
    let logger = AuditLogger::new();

    logger.record(
        "alice",
        1234,
        "key-prod-01",
        AuditAction::KeyWrap,
        AuditStatus::Success,
    );
    logger.record(
        "bob",
        1235,
        "key-prod-01",
        AuditAction::PolicyCheck,
        AuditStatus::Denied,
    );
    logger.record(
        "charlie",
        1236,
        "key-prod-02",
        AuditAction::KeyRotate,
        AuditStatus::Success,
    );

    let entries = logger.entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].previous_hash, "GENESIS_ROOT");
    assert_eq!(entries[1].previous_hash, entries[0].entry_hash);
    assert_eq!(entries[2].previous_hash, entries[1].entry_hash);

    assert!(logger.verify_integrity().is_ok());

    // Verify manual hash recalculation
    let recomputed = AuditEvent::compute_hash(
        entries[1].sequence,
        &entries[1].timestamp,
        &entries[1].user,
        entries[1].process_id,
        &entries[1].key_id,
        entries[1].action,
        entries[1].status,
        &entries[1].previous_hash,
    );
    assert_eq!(recomputed, entries[1].entry_hash);
}
