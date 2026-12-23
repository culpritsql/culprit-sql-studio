use culprit_model::Capability;
fn waits(source: &crate::ResolvedSnapshot<'_>) -> culprit_model::reports::dashboard::Tile {
    super::readings(source.wire(), source.access()).waits(source.waits().as_ref(), source.wire().workload.as_ref())
}
use culprit_model::reports::dashboard::TileStatus;

#[test]
fn slow_log_native_lock_totals_do_not_become_elapsed_shares_or_pressure_grades() {
    for product in ["MySQL 8.0.28", "MariaDB 11.8.9"] {
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
        snapshot.server.product = product.into();
        snapshot.server.capabilities.retain(|capability| *capability != Capability::PerformanceSchema);
        let workload = snapshot.workload.as_mut().unwrap();
        workload.kind = Some(culprit_model::WorkloadKind::SlowLog);
        workload.total_time_ms = 1_000.0;
        snapshot.waits = vec![crate::WaitStat {
            mechanism: None,
            category: culprit_model::waits::WaitClass::Lock.category().into(),
            wait_type: Some("native lock time".into()),
            wait_ms: Some(6_000.0),
            tasks: None,
        }];
        let roster = culprit_portable_roster::builtin_roster();
        let tile = waits(&crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap());
        assert_eq!(tile.status, TileStatus::Info);
        assert_eq!(tile.metrics[0].value, Some(6_000.0));
        assert!(tile.takeaway.contains("6.0 s of native lock time"), "{}", tile.takeaway);
        assert!(!tile.takeaway.contains('%') && !tile.takeaway.contains("of their time"), "{}", tile.takeaway);
    }
}

#[test]
fn native_category_totals_never_become_statement_elapsed_or_cpu_time() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let engine = owner.id();
        let mut snapshot = crate::analysis::waits::snapshot_with(engine.clone());
        snapshot.waits = vec![crate::WaitStat {
            mechanism: None,
            category: culprit_model::waits::WaitClass::Io.category().into(),
            wait_type: None,
            wait_ms: Some(6_000.0),
            tasks: None,
        }];
        let tile = waits(&crate::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap());
        assert_ne!(tile.metrics[0].label, "Statement execution time", "{engine:?}");
        assert!(
            !tile.detail.as_deref().is_some_and(|detail| detail.contains("including CPU and unclassified time")),
            "{engine:?}"
        );
    }
}
