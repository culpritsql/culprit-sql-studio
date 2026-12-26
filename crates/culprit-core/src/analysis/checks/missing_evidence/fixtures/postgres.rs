use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    coverage::sources,
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::{FileScope, OperationalCounter, OperationalCounterKind, SignalUnit, signal_id},
    workload::QueryFamily,
};
use culprit_postgres_knowledge::{
    maintenance::FreezeAge,
    scan_sources::{ARCHIVER, CHECKPOINTS, CHECKSUM_FAILURES, CONNECTIONS, STANDBY_CONFLICTS, SUBSCRIPTION_ERRORS},
};

use super::{connections, draft, fixture, of_the_server, sequence};
use crate::SnapshotDraft;

/// A managed server that anyone may reach, with a primary key that is nearly used up.
pub(super) fn managed() -> SnapshotDraft {
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .table("orders", |table| (table.rows, table.is_heap) = (Some(1_900_000_000.0), None))
        .column("orders", "id", "integer")
        .index("orders", "orders_pkey", &["id"], |index| {
            (index.is_primary_key, index.is_unique) = (true, true);
            (index.seeks, index.lookups, index.writes) = (None, None, None);
        })
        .query("7", "SELECT total FROM app.orders WHERE id IN ($1, $2)", |_| {})
        .query("8", "SELECT total FROM app.orders WHERE id IN ($1, $2, $3)", |_| {})
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "SELECT total FROM app.orders WHERE id IN (...)".into(),
                sample: "SELECT total FROM app.orders WHERE id IN ($1, $2)".into(),
                variants: 1_500.0,
                executions: 4_000.0,
                total_time_ms: 4_000.0,
                cached_bytes: None,
                query_ids: vec!["7".into(), "8".into()],
            });
        });
    let mut scan = draft(fixture, &[POSTURE_SOURCE, sources::SEQUENCE_CAPACITY]);
    scan.set_posture(Some(Box::new(PostureSnapshot {
        public_network_access: Some(true),
        tls_enforced: Some(false),
        password_auth_enabled: Some(true),
        backup_retention_days: Some(3),
        ..Default::default()
    })));
    scan.set_sequences(vec![sequence("ticket_number", 1_000)]);
    scan
}

/// Its MultiXacts are past the server's own limit, and pages failed their checksum.
pub(super) fn aging() -> SnapshotDraft {
    let read = [
        culprit_postgres_knowledge::scan_sources::MULTIXACTS.name,
        ARCHIVER.name,
        CHECKSUM_FAILURES.name,
        STANDBY_CONFLICTS.name,
        SUBSCRIPTION_ERRORS.name,
    ];
    let mut scan = draft(fixture(&culprit_postgres_portable::PROFILE), &read);
    crate::analysis::postgres_settings_fixture::set_multixacts(
        &mut scan,
        vec![FreezeAge { subject: "app.orders".into(), age: 600_000_000.0, freeze_max_age: Some(200_000_000.0) }],
    );
    scan.set_counters(vec![OperationalCounter {
        kind: OperationalCounterKind::ChecksumFailures,
        subject: "orders".into(),
        scope: FileScope::Database,
        count: 3.0,
        since: Some(ScanFixture::WINDOW_START.into()),
        last_event_at: Some("2026-10-11T10:00:00Z".into()),
        before: None,
    }]);
    scan
}

/// Its connections are nearly used up and most checkpoints were asked for, or neither.
pub(super) fn busy(is_busy: bool) -> SnapshotDraft {
    let percent = |busy| if is_busy { busy } else { 1.0 };
    let signals = vec![
        connections(percent(92.0)),
        of_the_server(signal_id::CHECKPOINTS_REQUESTED, percent(62.0), SignalUnit::Percent),
        of_the_server(signal_id::CHECKPOINTS, 50.0, SignalUnit::Count),
    ];
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .with(|fields| fields.pressure.get_or_insert_default().signals = signals);
    draft(fixture, &[CHECKPOINTS.name, CONNECTIONS.name])
}
