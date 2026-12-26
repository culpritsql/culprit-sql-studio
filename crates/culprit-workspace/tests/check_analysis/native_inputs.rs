//! Small native controls for the demo snapshots used by these integration tests.
use culprit_core::{
    SnapshotDraft,
    facts::{EngineFact, PostgresFact, postgres},
    telemetry::StatementGrantSnapshot,
};
use culprit_model::{coverage::SourceOutcome, resources::OpenTransaction};
use culprit_mssql::facts::scan::edit_statement_grants;
use culprit_postgres_knowledge::{
    retention::RetentionSnapshot,
    settings::cohort::{PostgresSettingsAcquisition, PostgresSettingsRead},
};

pub(super) fn cached_grant(snapshot: &mut SnapshotDraft) {
    let (read, coverage): (StatementGrantSnapshot, SourceOutcome) =
        serde_json::from_str(include_str!("inputs/cached-grant.json")).unwrap();
    assert!(read.is_valid());
    assert_eq!(read.description.target.database(), Some(&snapshot.database_identity()));
    edit_statement_grants(snapshot, |reads| *reads = vec![read]);
    snapshot.sources.retain(|row| row.source != coverage.source);
    snapshot.sources.push(coverage);
}

pub(super) fn replication_slot(snapshot: &mut SnapshotDraft, input: &str, display: OpenTransaction) {
    let mut read: RetentionSnapshot = serde_json::from_str(input).unwrap();
    let [slot] = read.holders.as_mut_slice() else { panic!("expected a single slot") };
    slot.observed_at.clone_from(&snapshot.taken_at);
    assert_eq!(slot.name, display.session);
    assert_eq!(slot.activity, display.activity);
    assert_eq!(slot.holder, display.holder);
    assert!(read.is_valid());
    postgres::scan::set_retention(snapshot, Some(read)).unwrap();
    snapshot.pressure.get_or_insert_default().oldest_transaction = Some(display);
}

pub(super) fn autovacuum_settings(snapshot: &mut SnapshotDraft) {
    let mut read: PostgresSettingsRead = serde_json::from_str(include_str!("inputs/autovacuum-settings.json")).unwrap();
    let PostgresSettingsAcquisition::Completed { context } = &read.acquisition else {
        panic!("expected a completed settings read")
    };
    let database = context.target.database().unwrap();
    assert_eq!(database.engine, snapshot.server.engine);
    assert_eq!(database.database, snapshot.server.database);
    snapshot.identity = Some(database.clone());

    // Preserve the order and values supplied by the test while keeping native scope and provenance.
    read.observations = snapshot
        .settings
        .iter()
        .filter_map(|setting| {
            let mut row = read.observations.iter().find(|row| row.name == setting.name)?.clone();
            row.value_in_use = Some(setting.value.clone());
            Some(row)
        })
        .collect();
    assert!(read.is_valid());
    snapshot
        .observations
        .retain(|row| !matches!(row.body.engine_fact(), Some(EngineFact::Postgres(PostgresFact::SettingsRead(_)))));
    snapshot.observations.push(read.into());
}
