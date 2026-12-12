use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use serde_json::json;
use tempfile::tempdir;
use vaelway_observability::audit::{JsonlFileAuditSink, VaelwayAuditLog};
use vaelx_audit_core::{AuditOutcome, AuditSink};

#[tokio::test]
async fn audit_anchor_detects_tail_deletion_empty_truncation_and_missing_anchor() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = VaelwayAuditLog::open(&path, "test").unwrap();
    for _ in 0..3 {
        audit
            .record_mutation("test", None, None, None, AuditOutcome::Ok, json!({}))
            .await
            .unwrap();
    }
    audit.flush().await.unwrap();
    assert!(audit.verify_chain().unwrap());
    #[cfg(unix)]
    for file in [&path, &dir.path().join("audit.head")] {
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let original = fs::read_to_string(&path).unwrap();
    let head = fs::read(dir.path().join("audit.head")).unwrap();
    let prefix = original.lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
    fs::write(&path, prefix).unwrap();
    assert!(!audit.verify_chain().unwrap());
    assert!(
        audit
            .record_mutation("test", None, None, None, AuditOutcome::Ok, json!({}))
            .await
            .is_err()
    );
    assert!(
        !JsonlFileAuditSink::open(&path)
            .unwrap()
            .verify_chain()
            .unwrap()
    );
    assert!(VaelwayAuditLog::open(&path, "test").is_err());
    fs::write(&path, "").unwrap();
    assert!(!audit.verify_chain().unwrap());
    fs::write(&path, original).unwrap();
    assert!(audit.verify_chain().unwrap());
    fs::remove_file(dir.path().join("audit.head")).unwrap();
    assert!(!audit.verify_chain().unwrap());
    assert!(VaelwayAuditLog::open(&path, "test").is_err());
    fs::write(dir.path().join("audit.head"), head).unwrap();
    assert!(audit.verify_chain().unwrap());
    assert!(
        !JsonlFileAuditSink::open(&path)
            .unwrap()
            .capabilities()
            .immutable_worm
    );
    fs::remove_file(&path).unwrap();
    assert!(VaelwayAuditLog::open(&path, "test").is_err());
}

#[tokio::test]
async fn concurrent_audit_appends_leave_one_verifiable_anchored_chain() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Arc::new(VaelwayAuditLog::open(&path, "test").unwrap());
    let mut tasks = Vec::new();
    for i in 0..24 {
        let audit = Arc::clone(&audit);
        tasks.push(tokio::spawn(async move {
            audit
                .record_mutation("test", None, None, None, AuditOutcome::Ok, json!({"i": i}))
                .await
                .unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert!(audit.verify_chain().unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 24);
    assert!(
        VaelwayAuditLog::open(&path, "test")
            .unwrap()
            .verify_chain()
            .unwrap()
    );
}
