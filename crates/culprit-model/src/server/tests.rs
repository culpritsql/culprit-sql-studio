use crate::version_at_least;

#[test]
fn server_versions_compare_by_number() {
    assert!(!version_at_least("5.7.44", [8, 0, 18]));
    assert!(!version_at_least("8.0.17-log", [8, 0, 18]));
    assert!(version_at_least("8.0.18", [8, 0, 18]));
    assert!(version_at_least("8.4.3", [8, 0, 18]));
    assert!(version_at_least("10.5.29-MariaDB-ubu2004", [10, 5, 0]));
    assert!(!version_at_least("10.5.29-MariaDB-ubu2004", [10, 6, 0]));
    assert!(version_at_least("8.0", [8, 0, 0]));
    // Unknown builds are never refused for their age.
    assert!(version_at_least("", [8, 0, 18]));
    assert!(version_at_least("unknown", [8, 0, 18]));
}

#[test]
fn what_was_read_after_all_is_no_longer_missing() {
    use crate::{Capability, EngineId, MissingCapability, ServerInfo};
    let missing = |capability| MissingCapability::new(capability, "not granted".into());
    let mut server = ServerInfo {
        engine: EngineId::from_static("fixture"),
        product: "Fixture".into(),
        version: "1".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "shop".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: false,
        capabilities: vec![],
        missing: vec![missing(Capability::StatementStats), missing(Capability::PlanCache)],
    };
    for _ in 0..2 {
        server.deliver(Capability::StatementStats);
        assert_eq!(server.capabilities, [Capability::StatementStats]);
        let left: Vec<_> = server.missing.iter().map(|missing| missing.capability).collect();
        assert_eq!(left, [Capability::PlanCache], "nothing was read for the other one");
    }
    // It was there, and a later read shows that it's missing after all. The newest reason is the one that counts.
    server.capabilities.push(Capability::TableStats);
    for reason in ["switched off", "not granted any more"] {
        server.lose(MissingCapability::new(Capability::StatementStats, reason.into()));
        assert_eq!(server.capabilities, [Capability::TableStats]);
        let left: Vec<_> = server.missing.iter().map(|one| (one.capability, one.reason.text())).collect();
        assert_eq!(left, [(Capability::PlanCache, "not granted"), (Capability::StatementStats, reason)]);
    }
    // A start after the read is a clock that is wrong, and then nobody knows how long the totals have run.
    server.started_at = Some("2030-05-06T04:00:00Z".into());
    let up = |at: &str| server.hours_up(at);
    assert_eq!((up("2030-05-06T05:30:00Z"), up("2030-05-06T04:00:00Z")), (Some(1.5), Some(0.0)));
    assert_eq!(up("2030-05-06T03:59:00Z"), None);
}
