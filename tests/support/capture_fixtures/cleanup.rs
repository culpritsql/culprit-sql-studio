//! Source-qualified cleanup points shared by both warehouse readers and offline analysis tests.
use super::{
    CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use crate::capture_fixtures::{fixture, source_partitions::replica_activity_evidence_cases};
use culprit_core::source_id;
use culprit_model::Counter;
use culprit_model::{ErrorCode, MeasurementScope};
use culprit_model::{
    NativeActivityIdentity,
    coverage::StateSourceCoverage,
    identity::SharedResourceKind,
    native_counters::{CounterUnit, NativeCounterSample},
};
use culprit_mssql::operations::{
    persistent_versions::{MssqlPersistentVersionStore, MssqlVersionCleanupSweep},
    transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction},
};
use culprit_postgres_knowledge::retention::CleanupHorizon;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupCase {
    PersistentVersions,
    NativeNulls,
    UnavailableColumns,
    EmptyHorizon,
    UnattributedParticipant,
    UnavailableNativeSources,
    UnrelatedOperationalCounter,
    LocalLoggedGenerator,
    LocalSnapshotProtector,
    LocalRecoveredHorizon,
    LocalUnavailableHorizon,
    LocalSnapshotZeroVersions,
    LocalSnapshotUnknownVersions,
    QualifiedEmptyRetention,
    UnqualifiedEmptyRetention,
    TiedRetention,
    UnorderedRetention,
    PartialRetention,
    UnavailableRetention,
}

pub fn cleanup_evidence_cases() -> Vec<(CleanupCase, CollectionDescription, Vec<TelemetryRecord>)> {
    use CleanupCase::*;
    [
        PersistentVersions,
        NativeNulls,
        UnavailableColumns,
        EmptyHorizon,
        UnattributedParticipant,
        UnavailableNativeSources,
        UnrelatedOperationalCounter,
        LocalLoggedGenerator,
        LocalSnapshotProtector,
        LocalRecoveredHorizon,
        LocalUnavailableHorizon,
        LocalSnapshotZeroVersions,
        LocalSnapshotUnknownVersions,
        QualifiedEmptyRetention,
        UnqualifiedEmptyRetention,
        TiedRetention,
        UnorderedRetention,
        PartialRetention,
        UnavailableRetention,
    ]
    .into_iter()
    .map(|case| {
        let (source, rows) = cleanup_evidence(case);
        (case, source, rows)
    })
    .collect()
}

pub fn cleanup_tamper_cases() -> Vec<(CleanupCase, &'static str, &'static str, serde_json::Value)> {
    use serde_json::json;
    vec![
        (
            CleanupCase::PersistentVersions,
            "mssql:mssql-persistent-version-store",
            "/pages_skipped_for_oldest_active_transaction",
            json!("9007199254740994"),
        ),
        (
            CleanupCase::PersistentVersions,
            "mssql:mssql-persistent-version-store",
            "/off_row_cleanup/started_without_offset",
            json!("2020-01-01T13:00:00.1234567Z"),
        ),
        (
            CleanupCase::PersistentVersions,
            "mssql:mssql-cleanup-horizon",
            "/oldest_confirmed/transaction/generation",
            json!("2020-01-01T12:00:01.003"),
        ),
        (
            CleanupCase::LocalSnapshotProtector,
            "mssql:mssql-cleanup-horizon",
            "/oldest_confirmed/session/generation",
            json!("2020-01-01T10:00:00.004"),
        ),
        (CleanupCase::LocalSnapshotZeroVersions, "counter-sample", "/value/value", json!("1")),
        (
            CleanupCase::TiedRetention,
            "postgres:retention-coverage",
            "/qualified_horizons",
            json!(["data", "catalog", "shared-catalog"]),
        ),
        (CleanupCase::TiedRetention, "postgres:retention", "/horizons/0/transactions_behind", json!("0")),
        (CleanupCase::TiedRetention, "postgres:retention", "/unresolved_session_id", json!("100")),
    ]
}

pub fn cleanup_evidence(case: CleanupCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    match case {
        CleanupCase::LocalLoggedGenerator
        | CleanupCase::LocalSnapshotProtector
        | CleanupCase::LocalRecoveredHorizon
        | CleanupCase::LocalUnavailableHorizon
        | CleanupCase::LocalSnapshotZeroVersions
        | CleanupCase::LocalSnapshotUnknownVersions => local_native(case),
        CleanupCase::QualifiedEmptyRetention => {
            complete_retention_inventory(crate::capture_fixtures::observations::retention_coverage_only_evidence(vec![
                CleanupHorizon::Data,
                CleanupHorizon::Catalog,
            ]))
        }
        CleanupCase::UnqualifiedEmptyRetention => complete_retention_inventory(
            crate::capture_fixtures::observations::retention_coverage_only_evidence(vec![]),
        ),
        CleanupCase::TiedRetention
        | CleanupCase::UnorderedRetention
        | CleanupCase::PartialRetention
        | CleanupCase::UnavailableRetention => retention(case),
        _ => native(case),
    }
}

fn native(case: CleanupCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    let CollectionTarget::Database(database) = &mut manifest.source.target else { unreachable!() };
    database.engine = culprit_portable_roster::engine_ids::MSSQL;
    let mut persistent = persistent_versions();
    if matches!(case, CleanupCase::NativeNulls | CleanupCase::UnavailableColumns) {
        persistent.pages_skipped_for_oldest_active_transaction = None;
        persistent.pages_skipped_for_long_snapshot_scan = None;
        persistent.pages_skipped_for_online_index_rebuild = None;
        persistent.pages_skipped_for_oldest_aborted_transaction = None;
    }
    if case == CleanupCase::UnavailableColumns {
        persistent.available_columns.retain(|name| {
            !matches!(
                name.as_str(),
                "pvs_off_row_page_skipped_oldest_active_xdesid"
                    | "pvs_off_row_page_skipped_min_useful_xts"
                    | "pvs_off_row_page_skipped_oldest_snapshot"
                    | "pvs_off_row_page_skipped_oldest_aborted_xdesid"
            )
        });
    }
    let mut horizon = MssqlCleanupHorizon {
        oldest_confirmed: Some(Box::new(transaction("57", "1001"))),
        oldest_unattributed_versioning: None,
    };
    if case == CleanupCase::UnattributedParticipant {
        let mut unknown = transaction("58", "1002");
        unknown.log_record_count = Some(Counter::new(0));
        unknown.log_bytes_used = None;
        unknown.snapshot_isolation = Some(false);
        horizon.oldest_unattributed_versioning = Some(Box::new(unknown));
    }
    if case == CleanupCase::EmptyHorizon {
        horizon.oldest_confirmed = None;
    }
    let mut rows = vec![
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id,
            "persistent-version-store",
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlPersistentVersionStore(Box::new(persistent)),
            )),
        )),
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            source_id::OPEN_TRANSACTIONS,
            "oldest-cleanup-transaction",
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCleanupHorizon(horizon),
            )),
        )),
    ];
    let mut sources = vec![
        StateSourceCoverage::collected(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id.into(), 1),
        StateSourceCoverage::observed(
            source_id::OPEN_TRANSACTIONS.into(),
            1,
            case != CleanupCase::UnattributedParticipant,
        ),
    ];
    if case == CleanupCase::EmptyHorizon {
        rows.remove(0);
        sources[0] = StateSourceCoverage::not_applicable(
            culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id.into(),
        );
    }
    if case == CleanupCase::UnavailableNativeSources {
        rows.clear();
        for source in &mut sources {
            *source = StateSourceCoverage::unavailable(source.source.clone(), ErrorCode::PermissionDenied, None);
        }
    }
    if case == CleanupCase::UnrelatedOperationalCounter {
        rows.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
            "unrelated-operational",
            "unrelated-counter",
            culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
                "unrelated-counter",
                17,
                CounterUnit::Count,
                MeasurementScope::Database,
                "unrelated_native_view",
                "native_value",
            )),
        )));
        sources.push(StateSourceCoverage::collected("unrelated-operational".into(), 1));
    }
    manifest.source.source = "retained-native-cleanup-points".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: rows.len() as u32,
        sources,
    });
    (manifest.source, rows)
}

/// The same canonical native facts are retained through the newly supported local Cleanup intake.
/// Recovery changes the original horizon, not the independently observed byte gauge.
fn local_native(case: CleanupCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = native(CleanupCase::EmptyHorizon);
    let (activity, _) = replica_activity_evidence_cases().remove(0);
    let SourcePartition::InstanceLocal { member: Some(mut member), epoch } = activity.partition else { unreachable!() };
    member.kind = SharedResourceKind::Instance;
    source.partition = SourcePartition::InstanceLocal { member: Some(member), epoch };
    let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
    database.incarnation = None;
    source.source = "mssql-cleanup".into();
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCleanupHorizon(horizon),
    )) = &mut row.body
    else {
        unreachable!()
    };
    match case {
        CleanupCase::LocalLoggedGenerator
        | CleanupCase::LocalSnapshotProtector
        | CleanupCase::LocalSnapshotZeroVersions
        | CleanupCase::LocalSnapshotUnknownVersions => {
            let mut participant = transaction("57", "1001");
            if matches!(
                case,
                CleanupCase::LocalSnapshotProtector
                    | CleanupCase::LocalSnapshotZeroVersions
                    | CleanupCase::LocalSnapshotUnknownVersions
            ) {
                participant.session.id = "58".into();
                participant.transaction.id = "1002".into();
                participant.snapshot_isolation = Some(true);
                participant.log_record_count = Some(Counter::new(0));
                participant.log_bytes_used = Some(Counter::new(0));
                participant.begin_lsn = None;
            }
            horizon.oldest_confirmed = Some(Box::new(participant));
        }
        CleanupCase::LocalRecoveredHorizon | CleanupCase::LocalUnavailableHorizon => {}
        _ => unreachable!(),
    }
    rows.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
        culprit_mssql::read_sources::resources::VERSION_STORE.id,
        "tempdb-version-store",
        culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
            "tempdb-version-store",
            if case == CleanupCase::LocalSnapshotZeroVersions { 0 } else { 64 },
            CounterUnit::Kibibytes,
            MeasurementScope::Database,
            "sys.dm_tran_version_store_space_usage",
            "reserved_space_kb",
        )),
    )));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Cleanup;
    snapshot
        .sources
        .push(StateSourceCoverage::collected(culprit_mssql::read_sources::resources::VERSION_STORE.id.into(), 1));
    if case == CleanupCase::LocalUnavailableHorizon {
        rows.remove(0);
        let coverage =
            snapshot.sources.iter_mut().find(|coverage| coverage.source == source_id::OPEN_TRANSACTIONS).unwrap();
        *coverage =
            StateSourceCoverage::unavailable(source_id::OPEN_TRANSACTIONS.into(), ErrorCode::PermissionDenied, None);
    }
    if case == CleanupCase::LocalSnapshotUnknownVersions {
        rows.retain(|row| !matches!(row, TelemetryRecord::Operational(row) if row.source == culprit_mssql::read_sources::resources::VERSION_STORE.id));
        let coverage = snapshot
            .sources
            .iter_mut()
            .find(|coverage| coverage.source == culprit_mssql::read_sources::resources::VERSION_STORE.id)
            .unwrap();
        *coverage = StateSourceCoverage::unavailable(
            culprit_mssql::read_sources::resources::VERSION_STORE.id.into(),
            ErrorCode::PermissionDenied,
            None,
        );
    }
    snapshot.records = rows.len() as u32;
    assert!(source.partition_is_consistent());
    assert!(source.partition.is_qualified());
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    (source, rows)
}

fn persistent_versions() -> MssqlPersistentVersionStore {
    let mut columns = [
        "persistent_version_store_size_kb",
        "pvs_filegroup_id",
        "online_index_version_store_size_kb",
        "current_aborted_transaction_count",
        "oldest_active_transaction_id",
        "oldest_aborted_transaction_id",
        "min_transaction_timestamp",
        "online_index_min_transaction_timestamp",
        "secondary_low_water_mark",
        "offrow_version_cleaner_start_time",
        "offrow_version_cleaner_end_time",
        "aborted_version_cleaner_start_time",
        "aborted_version_cleaner_end_time",
        "pvs_off_row_page_skipped_low_water_mark",
        "pvs_off_row_page_skipped_transaction_not_cleaned",
        "pvs_off_row_page_skipped_oldest_active_xdesid",
        "pvs_off_row_page_skipped_min_useful_xts",
        "pvs_off_row_page_skipped_oldest_snapshot",
        "pvs_off_row_page_skipped_oldest_aborted_xdesid",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    columns.sort();
    MssqlPersistentVersionStore {
        available_columns: columns,
        filegroup_id: Some(1),
        off_row_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        online_index_kibibytes: Some(Counter::new(0)),
        aborted_transactions: Some(Counter::new(5)),
        oldest_active_transaction_id: Some("1001".into()),
        oldest_aborted_transaction_id: Some("-1".into()),
        minimum_transaction_timestamp: Some("-9223372036854775808".into()),
        online_index_minimum_timestamp: Some("0".into()),
        secondary_low_water_mark: Some("9007199254740993".into()),
        off_row_cleanup: MssqlVersionCleanupSweep {
            started_without_offset: Some("2020-01-01T13:00:00.1234567".into()),
            ended_without_offset: None,
        },
        aborted_cleanup: MssqlVersionCleanupSweep { started_without_offset: None, ended_without_offset: None },
        pages_skipped_for_secondaries: Some(Counter::new(9_007_199_254_740_993)),
        pages_skipped_for_aborted_transactions: Some(Counter::new(7)),
        pages_skipped_for_oldest_active_transaction: Some(Counter::new(9_007_199_254_740_993)),
        pages_skipped_for_long_snapshot_scan: Some(Counter::new(0)),
        pages_skipped_for_online_index_rebuild: None,
        pages_skipped_for_oldest_aborted_transaction: Some(Counter::new(9)),
    }
}

fn transaction(session: &str, transaction: &str) -> MssqlCleanupTransaction {
    MssqlCleanupTransaction {
        session: NativeActivityIdentity { id: session.into(), generation: "2020-01-01T10:00:00.003".into() },
        transaction: NativeActivityIdentity { id: transaction.into(), generation: "2020-01-01T12:00:00.003".into() },
        observed_time_without_offset: "2020-01-01T13:00:00.003".into(),
        age_seconds: Some(Counter::new(3600)),
        program: Some("application-worker".into()),
        native_status: Some("sleeping".into()),
        log_record_count: Some(Counter::new(1)),
        log_bytes_used: Some(Counter::new(9_007_199_254_740_993)),
        begin_lsn: Some("9999999999999999999999999".into()),
        row_version_participant: true,
        snapshot_isolation: Some(false),
        transaction_sequence_number: Some(Counter::new(9_007_199_254_740_993)),
        versioning_age_seconds: Some(Counter::new(12)),
    }
}

fn retention(case: CleanupCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = crate::capture_fixtures::observations::retention_evidence();
    let TelemetryRecord::Operational(first) = &mut rows[1] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::Retention(holder),
    )) = &mut first.body
    else {
        unreachable!()
    };
    holder.horizons[0].native_value = "100000000".into();
    holder.horizons[1].native_value = "50000000".into();
    holder.horizons[1].transactions_behind = Some(Counter::new(250_000_000));
    let mut tied = holder.as_ref().clone();
    tied.identity.id = "second-native-slot".into();
    tied.name = "second-native-slot".into();
    tied.horizons.retain(|horizon| horizon.native_name == "xmin");
    rows.push(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        tied.source.clone(),
        tied.key().unwrap(),
        culprit_postgres_knowledge::facts::PostgresFact::Retention(Box::new(tied)).into(),
    )));
    if case == CleanupCase::UnorderedRetention {
        let TelemetryRecord::Operational(row) = &rows[2] else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::Retention(holder),
        )) = &row.body
        else {
            unreachable!()
        };
        let mut unknown = holder.as_ref().clone();
        unknown.identity.id = "unorderable-native-slot".into();
        unknown.name = "unorderable-native-slot".into();
        unknown.horizons[0].transactions_behind = None;
        rows.push(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            unknown.source.clone(),
            unknown.key().unwrap(),
            culprit_postgres_knowledge::facts::PostgresFact::Retention(Box::new(unknown)).into(),
        )));
    }
    let SourceObservation::Snapshot { snapshot: native, .. } = &mut source.observation else { unreachable!() };
    native.records = rows.len() as u32;
    native.sources[1] = StateSourceCoverage::observed(
        "pg_replication_slots".into(),
        rows.len() as u32 - 1,
        case != CleanupCase::PartialRetention,
    );
    if case == CleanupCase::UnavailableRetention {
        rows.truncate(1);
        native.records = 1;
        native.sources[1] =
            StateSourceCoverage::unavailable("pg_replication_slots".into(), ErrorCode::PermissionDenied, None);
    }
    complete_retention_inventory((source, rows))
}

fn complete_retention_inventory(
    (mut source, mut rows): (CollectionDescription, Vec<TelemetryRecord>),
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(coverage),
    )) = &mut row.body
    else {
        unreachable!()
    };
    coverage.native_sources =
        vec!["pg_stat_activity".into(), "pg_replication_slots".into(), "pg_prepared_xacts".into()];
    row.key = coverage.key().unwrap();
    let SourceObservation::Snapshot { snapshot: native, .. } = &mut source.observation else { unreachable!() };
    for name in ["pg_stat_activity", "pg_prepared_xacts"] {
        native.sources.push(StateSourceCoverage::collected(name.into(), 0));
    }
    (source, rows)
}

pub fn assert_cleanup_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.source(), source);
    assert_eq!(capture.records().len(), records.len());
    for record in records {
        let expected = ExportedRecord::new_in(
            source,
            capture.capture(),
            record.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        assert_eq!(capture.records().iter().filter(|row| row.row() == &expected).count(), 1);
    }
}
