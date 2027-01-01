//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, Cleanup, and enriched FocusedBlocking causes.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::{
    activity::locks::{MssqlObjectLockAvailability, MssqlObjectLockMode},
    backup_history::{self, MssqlBackupHistoryObservation, SOURCE as MSSQL_BACKUP_HISTORY_SOURCE},
    catalog::database_properties::{
        DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertyCode, MssqlDatabaseReplicaRole,
    },
    resources::space::{MssqlOperationalSpace, StoragePopulation},
};

use culprit_mssql_portable::reports::backup::{
    MssqlAzureSqlBackup, MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupRecord, MssqlBackupType,
};

use super::case_reading::{Claimed, Ran, TakingPart};
use super::*;
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_model::plan::digest;
use culprit_model::{
    CaptureIdentity, CaptureRevision, FileKind, MeasurementScope, Severity,
    check_evidence::{CheckAssessment, CheckStatus},
    coverage::{SourcePart, SourceState, StateSourceCoverage},
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedClaimKind, DerivedDisplayContext, DerivedGuidance, DerivedOutputCoverage,
        DerivedParticipantRole,
    },
    error::ErrorCode,
    identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterUnit, NativeCounterSample},
    resources::FileScope,
    time::{ResetMarker, SourceContinuity},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, ActivityWaitOwner, CollectionTarget, DeadlockEvent,
    DiagnosticCaptureRef, DiagnosticEvidenceRef, EventHistoryDescription, IncidentDatabaseSelector, ReferenceCoverage,
    SourcePartition, TelemetryStream, derived_diagnosis::DerivedFindingScope, wait_semantics::WaitCounterObservation,
};

use crate::capture_fixtures::ReadOnlyFixture;
use crate::capture_fixtures::blocking::BlockingCase;
use crate::capture_fixtures::cleanup::CleanupCase;
use crate::capture_fixtures::mssql_metadata_queue::MssqlMetadataQueueCase;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::recovery::reopen;
use culprit_mssql::dataset::MssqlDataset;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const RECORDED_AT: &str = "2020-01-01T12:02:00Z";

pub(super) fn display() -> DerivedDisplayContext {
    DerivedDisplayContext {
        connection_alias: "Approved operational alias".into(),
        environment: None,
        database_name: Some("AppDb".into()),
    }
}

/// With what the collector kept of the hours before.
pub(super) fn after(hours: &culprit_model::ledger::EarlierPages) -> EarlierAnalyses<'_> {
    EarlierAnalyses { hours: Some(hours), ..EarlierAnalyses::default() }
}

pub(super) fn policy() -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "controlled-operational-rules-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}

fn next_operational_capture() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(8_600_000);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

pub(super) async fn seal_operational(source: CollectionDescription, records: Vec<TelemetryRecord>) -> EvidenceCapture {
    seal_between(source, records, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await
}

/// The capture after its whole way through the archive, read with its own kind of rows.
pub(super) async fn seal_between(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    from: &str,
    until: &str,
) -> EvidenceCapture {
    let streams = source.observation.collection().streams();
    let families: Vec<_> = streams.iter().filter_map(|stream| EvidenceFamily::from_stream(*stream)).collect();
    let fixture = ReadOnlyFixture::capture_at(source, records, next_operational_capture(), from, until).await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    reader.read_capture(&range, &families, EvidenceReadBudget::default(), None).await.unwrap()
}

pub(super) fn mssql_database_base(
    dataset: SnapshotDataset,
    sources: Vec<StateSourceCoverage>,
    records: u32,
) -> CollectionDescription {
    let (mut base, _) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let snapshot = base.observation.snapshot().unwrap().clone();
    base.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset,
        observed_from: snapshot.observed_from,
        observed_until: snapshot.observed_until,
        records,
        sources,
    });
    assert!(base.partition_is_consistent());
    base
}

fn database_log(source: &CollectionDescription) -> MssqlOperationalSpace {
    let db_name = source.target.database().unwrap().database.clone();
    let observed_at = source.observation.snapshot().unwrap().observed_until.clone();
    MssqlOperationalSpace {
        kind: FileKind::Log,
        population: StoragePopulation::DatabaseTransactionLog,
        observed_at,
        database: Some(db_name),
        scope: FileScope::Database,
        native_name: None,
        total_bytes: Some(Counter::new(1_000_000_000)),
        used_bytes: Some(Counter::new(920_000_000)),
        limit_bytes: Some(Counter::new(1_000_000_000)),
        growth_enabled: Some(false),
        reuse_wait: Some("ACTIVE_TRANSACTION".into()),
        parts: vec![],
    }
}

#[tokio::test]
async fn retained_capacity_and_reuse_link_only_the_establishing_allocation_in_either_order() {
    let source = mssql_database_base(
        SnapshotDataset::Operational,
        vec![
            StateSourceCoverage::collected(source_id::LOG_CAPACITY.into(), 1),
            StateSourceCoverage::collected(source_id::FILE_CAPACITY.into(), 2),
        ],
        3,
    );
    let log = database_log(&source);
    let data = |name: &str, used: u64| MssqlOperationalSpace {
        kind: FileKind::Data,
        population: StoragePopulation::WritableOnlineDataFilegroups,
        native_name: Some(name.into()),
        used_bytes: Some(Counter::new(used)),
        reuse_wait: None,
        ..log.clone()
    };
    let record = |source: &str, key: &str, space| {
        TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            source,
            key,
            crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(Box::new(space)).into(),
        ))
    };
    let mut records = vec![
        record(source_id::FILE_CAPACITY, "private-point-1", data("spare", 5_000_000)),
        record(source_id::FILE_CAPACITY, "private-point-2", data("busy", 950_000_000)),
        record(source_id::LOG_CAPACITY, "private-point-1", log),
    ];
    for log_position in [2, 0] {
        let capture = seal_operational(source.clone(), records.clone()).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let original = capture.verified_original().unwrap();
        // The 92% log is informative for capacity but exceeds the separate reuse threshold.
        // The 95% constrained filegroup needs attention. Their display names are redacted.
        for (check, severity, position) in [
            ("log-reuse-blocked", Severity::High, log_position),
            ("storage-capacity", Severity::Low, log_position),
            ("storage-capacity", Severity::Medium, 1),
        ] {
            let row = output
                .findings
                .iter()
                .find(|row| row.finding.check == check && row.finding.severity == severity)
                .unwrap_or_else(|| panic!("missing {check} at {severity:?}"));
            assert_eq!(row.inputs, [original.reference(position).unwrap()], "{check} at {severity:?}");
            assert!(row.finding.facts.storage_point.is_none());
            assert!(!serde_json::to_string(&row.finding).unwrap().contains("private-point-"));
        }
        records.reverse();
    }
}

#[test]
fn a_storage_read_gap_has_the_same_reason_in_the_report_and_snapshot() {
    let source = mssql_database_base(
        SnapshotDataset::Operational,
        vec![StateSourceCoverage::collected(source_id::LOG_CAPACITY.into(), 1)],
        1,
    );
    let point = TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        source_id::LOG_CAPACITY,
        "database-transaction-log",
        crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(Box::new(database_log(&source))).into(),
    ));
    let buffer = RetainedCaptureBuffer::new(source, "log-coverage", vec![point]);
    let mut original = buffer.projection();
    let complete = retained_projection_report(&original).unwrap();
    let measured = complete.snapshot.source_outcome(source_id::LOG_CAPACITY).unwrap();
    assert_eq!(measured.state, SourceState::Collected);
    assert!(measured.reason.is_none());

    let gaps = [culprit_protocol::EvidenceGap {
        stream: Some(TelemetryStream::OperationalSamples),
        batch_id: None,
        row_ordinal: Some(0),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    original.rows.clear();
    original.gaps = &gaps;
    let report = retained_projection_report(&original).unwrap();
    let read = culprit_mssql::facts::scan::storage_read(&report.snapshot).unwrap();
    let storage = culprit_mssql::resources::space::report::explain(read).unwrap();
    assert_eq!(storage.sources[0].state, SourceState::Partial);
    assert!(storage.sources[0].reason.is_some());
    assert_eq!(report.snapshot.source_outcome(source_id::LOG_CAPACITY), Some(&storage.sources[0]));
}

#[tokio::test]
async fn operational_log_space_capture_synthesizes_log_reuse_blocked_and_storage_capacity_in_gold() {
    let source = mssql_database_base(
        SnapshotDataset::Operational,
        vec![StateSourceCoverage::collected(source_id::LOG_CAPACITY.into(), 1)],
        1,
    );
    let space = database_log(&source);
    let records = vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        source_id::LOG_CAPACITY,
        "database-transaction-log",
        crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(Box::new(space)).into(),
    ))];
    let capture = seal_operational(source, records).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(output.description.finding_evaluations.assessments[0].scope, DerivedFindingScope::Operational);

    let log_reuse = output
        .findings
        .iter()
        .find(|row| row.finding.check == "log-reuse-blocked")
        .expect("log-reuse-blocked synthesized from Operational capture");
    assert_eq!(log_reuse.finding.severity, Severity::High);
    assert!(log_reuse.finding.title.contains("ACTIVE_TRANSACTION"));
    assert_eq!(log_reuse.inputs, vec![capture.verified_original().unwrap().reference(0).unwrap()]);
    assert!(output.findings.iter().any(|row| row.finding.check == "storage-capacity"));
}

fn cache_summary() -> culprit_mssql::plan_cache::summary::PlanCacheSummary {
    culprit_mssql::plan_cache::summary::PlanCacheSummary {
        total_plans: 15_000,
        total_bytes: 5_368_709_120,
        adhoc_lookup_one_entries: 12_000,
        adhoc_lookup_one_bytes: 3_221_225_472,
        prepared_lookup_one_entries: 2_500,
        prepared_lookup_one_bytes: 1_073_741_824,
    }
}

fn cache_records(entries: &[NativeCounterSample]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let source = mssql_database_base(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PlanCacheSummary)),
        vec![StateSourceCoverage::collected(
            culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id.into(),
            entries.len() as u32,
        )],
        entries.len() as u32,
    );
    let records = entries
        .iter()
        .map(|sample| {
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id,
                &sample.key,
                culprit_core::ObservationBody::CounterSample(sample.clone()),
            ))
        })
        .collect();
    (source, records)
}

async fn cache_capture(entries: &[NativeCounterSample]) -> EvidenceCapture {
    let (source, records) = cache_records(entries);
    seal_operational(source, records).await
}

#[tokio::test]
async fn a_foreign_gauge_or_missing_subset_cannot_authorize_cache_advice() {
    let mut entries = cache_summary().counters();
    entries[3].unit = CounterUnit::Count;
    let (source, records) = cache_records(&entries);
    // Verify export and reopening refuse this row before asking synthesis to read the historical capture.
    let foreign_unit = ReadOnlyFixture::capture_selected_for_refusal(
        source,
        records,
        next_operational_capture(),
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
        culprit_evidence::analytical::test_support::retained::OriginalRefusal::MssqlDataset,
    )
    .await;
    let mut admitted = Vec::new();
    let mut inconsistent = cache_summary();
    inconsistent.prepared_lookup_one_entries = inconsistent.total_plans;
    for (name, capture) in [
        ("foreign unit", foreign_unit),
        ("missing prepared entries", cache_capture(&cache_summary().counters()[..4]).await),
        ("impossible subsets", cache_capture(&inconsistent.counters()).await),
    ] {
        if policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).is_ok() {
            admitted.push(name);
        }
    }
    assert!(admitted.is_empty(), "accepted invalid cache summaries: {admitted:?}");
}

#[tokio::test]
async fn plan_cache_summary_capture_synthesizes_single_use_plan_cache_bloat_without_workload_text() {
    let mut entries = cache_summary().counters();
    entries.reverse();
    let capture = cache_capture(&entries).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let bloat = output
        .findings
        .iter()
        .find(|row| row.finding.id == "query-family:plan-cache")
        .expect("single-use plan-cache bloat synthesized without query text");
    assert_eq!(bloat.finding.severity, Severity::Medium);
    let original = capture.verified_original().unwrap();
    let expected = (2..6).map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
    assert_eq!(bloat.inputs, expected, "prepared lookups are not single-use plan evidence");
    let qf_eval =
        output.description.finding_evaluations.checks.iter().find(|eval| eval.check == "query-family").unwrap();
    assert_eq!(qf_eval.status, CheckStatus::Findings);

    let healthy = culprit_mssql::plan_cache::summary::PlanCacheSummary {
        total_plans: 500,
        total_bytes: 52_428_800,
        adhoc_lookup_one_entries: 10,
        adhoc_lookup_one_bytes: 104_857,
        prepared_lookup_one_entries: 400,
        prepared_lookup_one_bytes: 40_000_000,
    };
    let healthy_capture = cache_capture(&healthy.counters()).await;
    let healthy_output = policy().synthesize_captures(&healthy_capture, &[], RECORDED_AT, &display()).unwrap();
    let healthy_qf =
        healthy_output.description.finding_evaluations.checks.iter().find(|eval| eval.check == "query-family").unwrap();
    assert_eq!(
        healthy_qf.status,
        CheckStatus::InsufficientEvidence,
        "without query history, absence of plan-cache bloat never falsely marks SQL query-family grouping clean"
    );
}

#[tokio::test]
async fn cleanup_capture_synthesizes_held_cleanup_for_confirmed_database_horizon() {
    let (source, records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let capture = seal_operational(source, records).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let held = output
        .findings
        .iter()
        .find(|row| row.finding.check == "held-cleanup")
        .expect("held-cleanup synthesized from Cleanup capture");
    assert!(!held.inputs.is_empty());
    assert_eq!(held.guidance, DerivedGuidance::HistoricalRequiresFreshVerification);
}

fn retained_operational_report(capture: &EvidenceCapture) -> culprit_model::Result<culprit_core::Report> {
    retained_projection_report(&capture.verified_original()?)
}

fn retained_projection_report(original: &NativeProjection<'_>) -> culprit_model::Result<culprit_core::Report> {
    let roster = crate::fixture_admission::fixture_roster();
    let result = crate::collected_evidence::analyze_operational_original_in(
        original,
        &Default::default(),
        &culprit_core::analysis::Pipeline::builtin(),
        roster,
        roster.require(&original.source().target.engine())?,
    )?;
    Ok(result.report)
}

#[tokio::test]
async fn a_local_cleanup_read_without_its_member_cannot_support_a_retained_transaction() {
    let (mut source, records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let qualified = seal_operational(source.clone(), records.clone()).await;
    let report = retained_operational_report(&qualified).unwrap();
    assert!(report.snapshot.pressure.as_ref().unwrap().oldest_transaction.is_some());

    source.partition = SourcePartition::Target;
    assert!(source.partition_is_consistent());
    let unqualified = seal_operational(source, records).await;
    assert!(crate::collected_resources::cleanup(&unqualified).is_err());
    assert!(retained_operational_report(&unqualified).is_err());
}

#[tokio::test]
async fn retained_cleanup_preserves_the_native_sleeping_writer_without_borrowing_version_store_bytes() {
    use culprit_model::resources::TransactionActivity;
    let (source, records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let capture = seal_operational(source, records).await;
    let report = retained_operational_report(&capture).unwrap();
    let owner = report.snapshot.pressure.as_ref().unwrap().oldest_transaction.as_ref().unwrap();
    assert_eq!(owner.wrote, Some(true));
    assert_eq!(owner.held_bytes, None, "database version usage cannot establish a writer's snapshot");
    assert_eq!(owner.activity, TransactionActivity::IdleInTransaction);
    assert_eq!(owner.state, None);
    assert_eq!(owner.database, None);
    assert!(report.findings.iter().any(|finding| finding.check == "held-cleanup"));
}

#[tokio::test]
async fn retained_cleanup_preserves_an_unknown_log_count_and_zero_vs_unmeasured_version_usage() {
    use culprit_model::resources::TransactionActivity;
    for (case, expected) in [
        (CleanupCase::LocalSnapshotProtector, Some(64.0 * 1024.0)),
        (CleanupCase::LocalSnapshotZeroVersions, Some(0.0)),
        (CleanupCase::LocalSnapshotUnknownVersions, None),
    ] {
        let (source, mut records) = crate::capture_fixtures::cleanup::cleanup_evidence(case);
        let TelemetryRecord::Operational(row) = &mut records[0] else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCleanupHorizon(horizon),
        )) = &mut row.body
        else {
            unreachable!()
        };
        let owner = horizon.oldest_confirmed.as_mut().unwrap();
        owner.native_status = Some("running".into());
        owner.log_record_count = None;
        owner.log_bytes_used = None;
        let capture = seal_operational(source, records).await;
        let report = retained_operational_report(&capture).unwrap();
        let owner = report.snapshot.pressure.as_ref().unwrap().oldest_transaction.as_ref().unwrap();
        assert_eq!(owner.wrote, None);
        assert_eq!(owner.activity, TransactionActivity::Snapshot);
        assert_eq!(owner.held_bytes, expected);
    }
}

#[tokio::test]
async fn retained_cleanup_rejects_a_different_gauge_of_the_same_unit() {
    let (source, mut records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalSnapshotProtector);
    let TelemetryRecord::Operational(row) = &mut records[1] else { unreachable!() };
    let culprit_core::ObservationBody::CounterSample(sample) = &mut row.body else { unreachable!() };
    sample.native_name = "unrelated_space_kb".into();
    let capture = seal_operational(source, records).await;
    assert!(retained_operational_report(&capture).is_err());
}

#[tokio::test]
async fn retained_cleanup_cites_the_exact_horizon_and_only_a_version_gauge_used_by_the_diagnosis() {
    for (case, expected) in [
        (CleanupCase::LocalLoggedGenerator, vec![0]),
        (CleanupCase::LocalSnapshotProtector, vec![0, 1]),
        (CleanupCase::LocalSnapshotZeroVersions, vec![0]),
        (CleanupCase::LocalSnapshotUnknownVersions, vec![0]),
    ] {
        let (source, records) = crate::capture_fixtures::cleanup::cleanup_evidence(case);
        let capture = seal_operational(source, records).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let held = output.findings.iter().find(|row| row.finding.check == "held-cleanup").unwrap();
        let original = capture.verified_original().unwrap();
        let evidence = expected.into_iter().map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
        assert_eq!(held.inputs, evidence, "{case:?}");
    }
}

#[test]
fn blocking_explanations_require_distinct_original_positions_for_the_waiter_and_owner() {
    let (source, rows) = crate::capture_fixtures::blocking::blocking_evidence(BlockingCase::IdleOwner);
    let capture = RetainedCaptureBuffer::new(source, "blocking-positions", rows);
    let mut original = capture.projection();
    let roster = crate::fixture_admission::fixture_roster();
    let admitted = explanations::blocking_in(&original, roster).unwrap();
    assert!(admitted.victim_summary.is_some());
    let owner = &original.rows[1];
    original.rows[1] = culprit_core::evidence::OriginalProjectionRecord::new(
        owner.row(),
        original.rows[0].row_ordinal(),
        owner.native_payload_sha256().into(),
    );
    assert!(explanations::blocking_in(&original, roster).is_err());
}

#[tokio::test]
async fn retained_idle_transaction_uses_postgres_prevention_and_requires_verified_scope() {
    let (idle_source, idle_records) = crate::capture_fixtures::blocking::blocking_evidence(BlockingCase::IdleOwner);
    let idle_fixture = Fixture::new(idle_source, idle_records).await;
    let idle_capture = idle_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let idle_original = idle_capture.verified_original().unwrap();
    let idle_exp = explanations::blocking_in(&idle_original, crate::fixture_admission::fixture_roster()).unwrap();
    assert!(
        idle_exp
            .victim_summary
            .as_ref()
            .map(|message| message.render())
            .as_deref()
            .is_some_and(|text| text.contains("43") && text.contains("3 min")),
        "{:?}",
        idle_exp.victim_summary
    );
    assert!(idle_exp.claimed().contains("idle"));
    assert!(
        idle_exp.action.as_ref().map(|message| message.render()).as_deref().is_some_and(|text| text.contains("COMMIT"))
    );

    let pg = crate::fixture_admission::fixture_roster().require(&engine_ids::POSTGRES).unwrap();
    let action = idle_exp.action.as_ref().unwrap().render();
    let mechanism = idle_exp.claimed();
    for text in [&action, &mechanism] {
        assert!(!text.contains("XACT_ABORT") && !text.contains("BEGIN TRAN"), "{text}");
    }
    assert!(action.contains(&pg.spec().idle_in_transaction_prevention_advice()), "{action}");
    assert!(idle_exp.verify.as_ref().is_some_and(|verify| !verify.render().is_empty()));

    let (unverified_source, unverified_records) =
        crate::capture_fixtures::blocking::blocking_evidence(BlockingCase::UnverifiedOriginal);
    let unverified_fixture = Fixture::new(unverified_source, unverified_records).await;
    let unverified_capture = unverified_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let unverified_original = unverified_capture.verified_original().unwrap();
    let unverified_exp =
        explanations::blocking_in(&unverified_original, crate::fixture_admission::fixture_roster()).unwrap();
    assert!(unverified_exp.victim_summary.is_none());
}

async fn object_lock_explanation(
    holder: MssqlMetadataQueueCase,
    wait_type: Option<&str>,
    mode: Option<&str>,
    native: Option<MssqlObjectLockAvailability>,
) -> explanations::Explanation {
    let (mut mssql_source, mut mssql_records) =
        crate::capture_fixtures::mssql_metadata_queue::mssql_metadata_queue_evidence(holder);
    let holder = mssql_records.remove(2);
    mssql_records.truncate(1);
    {
        let TelemetryRecord::Activity(victim) = &mut mssql_records[0] else { panic!() };
        let TelemetryRecord::Activity(holder_obs) = &holder else { panic!() };
        let holder_owner = ActivityWaitOwner::Session {
            id: holder_obs.key.session.id.clone(),
            generation: Some(holder_obs.key.session.generation.clone()),
        };
        let native = native.map(|availability| {
            let mut point = crate::capture_fixtures::mssql_metadata_queue::point(
                victim,
                holder_obs,
                MssqlObjectLockMode::from_native(mode.unwrap()),
                None,
            );
            point.availability = availability;
            Box::new(culprit_mssql::activity::locks::MssqlActivityLock::Object(Box::new(point)).into())
        });
        let wait = victim.wait.as_mut().unwrap();
        wait.native_type = wait_type.map(str::to_owned);
        wait.owners = vec![holder_owner];
        wait.resources = Some(vec![LockWait {
            session: victim.key.session.id.clone(),
            mode: mode.map(str::to_owned),
            resource: Some("OBJECT".into()),
            object: Some("dbo.Orders".into()),
            index: None,
            native,
        }]);
    }
    mssql_records.push(holder);
    let mut parent_source = mssql_source.clone();
    {
        let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
            ..
        } = &mut mssql_source.observation
        else {
            panic!();
        };
        snapshot.native_rows = 2;
        snapshot.observations = 2;
        snapshot.coverage.records = 2;
        let TelemetryRecord::Activity(victim_after) = &mssql_records[0] else { panic!() };
        result.focus.original = (**victim_after).clone();
        let parent_capture = result.focus.parent.capture.clone();
        parent_source.source = source_id::SESSIONS.into();
        parent_source.observation = SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: snapshot.epoch.clone(),
            database_writable: snapshot.database_writable,
            observed_from: "2020-01-01T12:00:00Z".into(),
            at: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected(source_id::SESSIONS.into(), 1),
        });
        let mut parent_victim = mssql_records[0].clone();
        if let TelemetryRecord::Activity(obs) = &mut parent_victim {
            obs.wait.as_mut().unwrap().resources = None;
        }
        let exported = ExportedRecord::new(&parent_source, &parent_capture, parent_victim).unwrap();
        result.focus.parent =
            DiagnosticEvidenceRef::from_export(&parent_source, &digest(b"mssql-object-lock-parent"), &exported, 0)
                .unwrap();
    }
    let mssql_fixture = Fixture::new(mssql_source, mssql_records).await;
    let mssql_capture = mssql_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let mssql_original = mssql_capture.verified_original().unwrap();
    explanations::blocking_in(&mssql_original, crate::fixture_admission::fixture_roster()).unwrap()
}

#[tokio::test]
async fn retained_idle_transaction_keeps_sql_server_prevention_when_only_an_open_count_is_known() {
    let explanation =
        object_lock_explanation(MssqlMetadataQueueCase::Observed, Some("LCK_M_SCH_M"), Some("Sch-M"), None).await;
    let action = explanation.action.unwrap().render();
    assert!(action.contains("XACT_ABORT"), "{action}");
    assert!(!action.contains("TOP (1000)"), "{action}");
}

#[tokio::test]
async fn retained_object_lock_requires_a_data_lock_before_suggesting_escalation() {
    for (wait, mode) in [
        (None, Some("Sch-M")),
        (None, None),
        (Some("LCK_M_SCH_M"), Some("Sch-M")),
        (Some("LCK_M_X"), Some("Sch-M")),
        (Some("LCK_M_X"), None),
        (Some("LCK_M_X"), Some("S")),
        (Some("LCK_M_OTHER"), Some("OTHER")),
    ] {
        let explanation = object_lock_explanation(MssqlMetadataQueueCase::RunningHolder, wait, mode, None).await;
        let action = explanation.action.as_ref().unwrap().render();
        let mechanism = explanation.claimed();
        assert!(
            !action.contains("TOP (1000)") && !mechanism.contains("5,000"),
            "{wait:?} {mode:?} {action} {mechanism}"
        );
    }
    let mssql_exp =
        object_lock_explanation(MssqlMetadataQueueCase::RunningHolder, Some("LCK_M_X"), Some("X"), None).await;
    let mechanism = mssql_exp.claimed();
    assert!(
        ["dbo.Orders", "OBJECT", "5,000", "cannot confirm escalation"].iter().all(|text| mechanism.contains(text)),
        "{mechanism}"
    );
    // The server named the lock and not why it was that large.
    let escalation = |(_, said): &&(DerivedClaimKind, culprit_model::i18n::Message)| said.render().contains("5,000");
    let (kind, _) = mssql_exp.claims.iter().find(escalation).unwrap();
    assert_eq!(*kind, DerivedClaimKind::Hypothesis);
    assert!(
        mssql_exp
            .action
            .as_ref()
            .map(|message| message.render())
            .as_deref()
            .is_some_and(|text| text.contains("TOP (1000)"))
    );
}

#[tokio::test]
async fn retained_object_lock_respects_incomplete_native_settlement_despite_matching_mode_and_wait() {
    use MssqlObjectLockAvailability::{Limited, Observed, PermissionDenied};
    for availability in [Limited, PermissionDenied, Observed] {
        let explanation = object_lock_explanation(
            MssqlMetadataQueueCase::RunningHolder,
            Some("LCK_M_X"),
            Some("X"),
            Some(availability),
        )
        .await;
        let action = explanation.action.as_ref().unwrap().render();
        let mechanism = explanation.claimed();
        assert_eq!(action.contains("TOP (1000)"), availability == Observed, "{availability:?} {action}");
        assert_eq!(mechanism.contains("5,000"), availability == Observed, "{availability:?} {mechanism}");
    }
}

pub(super) struct RetainedCaptureBuffer {
    source: CollectionDescription,
    original: DiagnosticCaptureRef,
    exported: Vec<ExportedRecord>,
    coverage: ReferenceCoverage,
}

impl RetainedCaptureBuffer {
    pub(super) fn new(source: CollectionDescription, observation_id: &str, records: Vec<TelemetryRecord>) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(9_100_000);
        let capture = CaptureIdentity {
            observation_id: observation_id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "deadlock-test-outbox".into(),
                owner_epoch: "1".into(),
                sequence: SEQ.fetch_add(1, Ordering::SeqCst).to_string(),
            }),
        };
        let manifest_sha256 = digest(observation_id.as_bytes()).into();
        let original = DiagnosticCaptureRef {
            capture: capture.clone(),
            manifest_sha256,
            source_scope_id: source.captured_range().unwrap().scope_id,
        };
        let exported = records
            .into_iter()
            .map(|record| ExportedRecord::new(&source, &capture, record).unwrap())
            .collect::<Vec<_>>();
        Self {
            source,
            original,
            exported,
            coverage: ReferenceCoverage { integrity_complete: true, complete: true, ..Default::default() },
        }
    }

    pub(super) fn source(&self) -> &CollectionDescription {
        &self.source
    }

    pub(super) fn projection(&self) -> NativeProjection<'_> {
        let mut ordinals = std::collections::BTreeMap::<&'static str, u32>::new();
        let rows = self
            .exported
            .iter()
            .map(|row| {
                let ord = ordinals.entry(row.record.stream().file_name()).or_insert(0);
                let current = *ord;
                *ord += 1;
                culprit_core::evidence::OriginalProjectionRecord::new(row, current, row.payload_sha256().unwrap())
            })
            .collect();
        let streams = self
            .source
            .observation
            .collection()
            .streams()
            .iter()
            .map(|stream| (*stream, ordinals.get(stream.file_name()).copied().unwrap_or_default()))
            .collect();
        NativeProjection {
            source: &self.source,
            receipt: self.original.clone(),
            rows,
            coverage: &self.coverage,
            streams,
            collected_from: "2020-01-01T12:00:00Z",
            collected_until: "2020-01-01T12:00:01Z",
            gaps: &[],
        }
    }
}

#[test]
fn retained_native_failure_reports_refuse_a_different_payload_at_the_original_position() {
    use crate::capture_fixtures::native_failures::native_failure_evidence_cases;
    use crate::collected_resources::native_failures_from_original;
    for (source, rows) in native_failure_evidence_cases() {
        let capture = RetainedCaptureBuffer::new(source, "native-failure-receipt", rows);
        let mut original = capture.projection();
        assert!(!native_failures_from_original(&original).unwrap().entries.is_empty());
        let first = &original.rows[0];
        original.rows[0] = culprit_core::evidence::OriginalProjectionRecord::new(
            first.row(),
            first.row_ordinal(),
            digest(b"other native observation"),
        );
        assert!(native_failures_from_original(&original).is_err());
    }
}

pub(super) fn sample_deadlock_record() -> TelemetryRecord {
    let mut event = DeadlockEvent {
        position: digest(b"deadlock-occurrence-1"),
        file_id: digest(b"system_health_0_1.xel"),
        file_offset: "4096".into(),
        graph_ordinal: 0,
        at: "2020-01-01T11:55:00.000000000Z".into(),
        processes: vec![
            culprit_model::deadlock::DeadlockProcess {
                id: "process1".into(),
                session: Some("52".into()),
                victim: true,
                statement: Some("SELECT OrderTotal FROM dbo.Orders WHERE CustomerId = 42".into()),
                wait_mode: Some("S".into()),
                ..Default::default()
            },
            culprit_model::deadlock::DeadlockProcess {
                id: "process2".into(),
                session: Some("67".into()),
                victim: false,
                statement: Some("UPDATE dbo.Orders SET Status = 'PAID' WHERE OrderId = 99".into()),
                wait_mode: Some("X".into()),
                ..Default::default()
            },
        ],
        resources: vec![
            culprit_model::deadlock::DeadlockResource {
                id: "keylock1".into(),
                kind: "keylock".into(),
                object: Some("dbo.Orders".into()),
                index: Some("PK_Orders".into()),
                holders: vec![culprit_model::deadlock::LockHolder {
                    process: "process2".into(),
                    mode: Some("X".into()),
                }],
                waiters: vec![culprit_model::deadlock::LockHolder {
                    process: "process1".into(),
                    mode: Some("S".into()),
                }],
            },
            culprit_model::deadlock::DeadlockResource {
                id: "keylock2".into(),
                kind: "keylock".into(),
                object: Some("dbo.Orders".into()),
                index: Some("IX_Orders_CustomerId".into()),
                holders: vec![culprit_model::deadlock::LockHolder {
                    process: "process1".into(),
                    mode: Some("S".into()),
                }],
                waiters: vec![culprit_model::deadlock::LockHolder {
                    process: "process2".into(),
                    mode: Some("X".into()),
                }],
            },
        ],
        pattern: culprit_model::deadlock::DeadlockPattern::KeyLookup,
    };
    event.redact_in(crate::fixture_admission::fixture_engine(engine_ids::MSSQL).spec());
    TelemetryRecord::Deadlock(event)
}

/// What the collector's diagnosis of a read with one deadlock saves about its incident.
pub(super) fn diagnosed(original: &NativeProjection<'_>) -> RetainedCaptureBuffer {
    let reference = original.reference(0).unwrap();
    let row = DiagnosticOriginalRow { reference: &reference, record: &original.records()[0].row().record };
    let update =
        observe_diagnostic_original(original.source(), original.original(), &[row], None, &[], "2020-01-01T12:00:02Z")
            .unwrap();
    assert_eq!(update.revisions.len(), 1);
    let settled = update.revisions[0].episode.finish_original_observation_planning().unwrap();
    let revision = DiagnosticRevision::between(None, settled.clone(), "2020-01-01T12:00:03Z").unwrap().unwrap();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: settled.scope.target.clone(),
        input: original.original().clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let source = CollectionDescription {
        target: settled.scope.target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent: original.original().clone(),
            step_id: digest(b"deadlock-gold-step"),
            analyzed_at: revision.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(settled.scope.binding_key().unwrap(), settled.scope.clone())].into(),
        }),
    };
    let revision = culprit_core::Observation::sample(
        DIAGNOSTICS_SOURCE,
        revision.id.clone(),
        culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
    );
    let records = vec![TelemetryRecord::Operational(revision), TelemetryRecord::DiagnosticCheckpoint(checkpoint)];
    RetainedCaptureBuffer::new(source, &format!("diagnosis of {}", original.capture().observation_id), records)
}

pub(super) fn complete_deadlock_history(until: &str) -> RetainedCaptureBuffer {
    let (base, _) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let from = "2020-01-01T11:55:00Z";
    let source = CollectionDescription {
        target: base.target,
        partition: SourcePartition::Target,
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: from.into(),
            until: until.into(),
            observed_at: "2020-01-01T12:00:00Z".into(),
            retained_from: Some(from.into()),
            history_complete: true,
            read_until: None,
            next: None,
            unavailable_error: None,
        }),
    };
    let TelemetryRecord::Deadlock(mut second) = sample_deadlock_record() else { unreachable!() };
    second.position = digest(b"deadlock-occurrence-2");
    RetainedCaptureBuffer::new(
        source,
        "db-deadlock-complete",
        vec![sample_deadlock_record(), TelemetryRecord::Deadlock(second)],
    )
}

fn replay_deadlocks(proof: &NativeProjection<'_>) -> culprit_model::deadlock::DeadlockReport {
    retained_projection_report(proof).unwrap().snapshot.deadlocks.as_ref().unwrap().clone()
}

#[test]
fn retained_deadlocks_keep_the_positive_native_window_to_the_nanosecond() {
    for (until, seconds) in [("2020-01-01T11:55:00.000000001Z", 1e-9), ("2020-01-01T11:55:01.250Z", 1.25)] {
        let buffer = complete_deadlock_history(until);
        let history = replay_deadlocks(&buffer.projection());
        assert_eq!(history.since_hours, seconds / 3600.0);
        assert!(!history.recent_only);
        assert!(history.note.is_none());
        assert_eq!(history.deadlocks.len(), 2);
        assert_ne!(history.deadlocks[0].id, history.deadlocks[1].id);
    }
}

#[test]
fn simultaneous_deadlocks_retain_native_order_when_archive_delivery_is_reversed() {
    let capture = complete_deadlock_history("2020-01-01T11:56:00Z");
    let mut original = capture.projection();
    let expected = replay_deadlocks(&original);
    assert_eq!(expected.deadlocks.len(), 2);
    assert_eq!(expected.deadlocks[0].at, expected.deadlocks[1].at);
    assert_ne!(expected.deadlocks[0].id, expected.deadlocks[1].id);
    original.rows.reverse();
    let reopened = replay_deadlocks(&original);
    let ids = |report: &culprit_model::deadlock::DeadlockReport| {
        report.deadlocks.iter().map(|event| event.id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(ids(&reopened), ids(&expected));
}

#[test]
fn deadlock_findings_keep_the_original_receipt_order_on_reversed_delivery() {
    let capture = complete_deadlock_history("2020-01-01T11:56:00Z");
    let mut original = capture.projection();
    let expected = [original.reference(0).unwrap(), original.reference(1).unwrap()];
    for _ in 0..2 {
        let gold = policy().analyze_originals(&[&original], RECORDED_AT, &display(), vec![]).unwrap();
        gold.validate().unwrap();
        let finding = gold.findings.iter().find(|row| row.finding.check == "deadlocks").unwrap();
        assert_eq!(finding.inputs, expected);
        original.rows.reverse();
    }
}

#[test]
fn a_deadlock_that_a_server_recorded_names_its_table_and_concerns_no_other_database() {
    let server = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    };
    let RetainedCaptureBuffer { mut source, exported, .. } = complete_deadlock_history("2020-01-01T11:56:00Z");
    let of_the_server = IncidentDatabaseSelector::of_shared(&server).unwrap();
    source.target = CollectionTarget::Shared(server.clone());
    source.partition = SourcePartition::InstanceLocal { member: Some(server), epoch: Some("fixture-start".into()) };
    let recorded = exported.into_iter().map(|row| row.record).collect();
    let capture = RetainedCaptureBuffer::new(source, "server-deadlock-complete", recorded);
    let output = policy().analyze_originals(&[&capture.projection()], RECORDED_AT, &display(), vec![]).unwrap();
    output.validate().unwrap();
    let [row] = output.findings.as_slice() else { panic!("{}", output.findings.len()) };
    assert_eq!(row.finding.check, "deadlocks");
    assert_eq!(row.database, Some(of_the_server));
    assert_eq!(row.finding.subject.name, "dbo.Orders");
    assert!(!row.finding.summary.contains("every database"), "{}", row.finding.summary);
}

#[test]
fn retained_deadlocks_refuse_repeated_graphs_and_events_outside_the_qualified_window() {
    let buffer = complete_deadlock_history("2020-01-01T11:56:00Z");
    let source = &buffer.source;
    let history = source.observation.events().unwrap();
    let owner = crate::fixture_admission::fixture_engine(source.target.engine());
    let bind = |engine| {
        culprit_evidence::original_projection::deadlocks::History::bind(&source.source, &source.target, history, engine)
    };
    assert!(bind(crate::fixture_admission::fixture_engine(engine_ids::SQLITE)).is_err());
    let replay = bind(owner).unwrap();
    let TelemetryRecord::Deadlock(mut event) = sample_deadlock_record() else { unreachable!() };
    let mut measured = culprit_evidence::original_projection::finding::OperationalEvidence::bind(&buffer.projection());
    assert!(replay.report([Ok((0, &event)), Ok((1, &event))].into_iter(), true, &mut measured).is_err());
    let mut other = event.clone();
    other.graph_ordinal += 1;
    assert!(replay.report([Ok((0, &event)), Ok((0, &other))].into_iter(), true, &mut measured).is_err());
    event.at.clone_from(&history.until);
    assert!(replay.deadlocks(&event).is_err());
}

#[test]
fn retained_deadlock_groups_do_not_borrow_other_objects_event_receipts() {
    let source = complete_deadlock_history("2020-01-01T11:56:00Z").source;
    let TelemetryRecord::Deadlock(mut other) = sample_deadlock_record() else { unreachable!() };
    let mut repeat = other.clone();
    other.graph_ordinal = 1;
    repeat.graph_ordinal = 2;
    for resource in &mut other.resources {
        resource.object = Some("dbo.Invoices".into());
    }
    other.redact_in(crate::fixture_admission::fixture_engine(engine_ids::MSSQL).spec());
    let capture = RetainedCaptureBuffer::new(
        source,
        "distinct-deadlock-groups",
        vec![sample_deadlock_record(), TelemetryRecord::Deadlock(other), TelemetryRecord::Deadlock(repeat)],
    );
    let mut original = capture.projection();
    let invoices = [original.reference(1).unwrap()];
    let orders = [original.reference(0).unwrap(), original.reference(2).unwrap()];
    for _ in 0..3 {
        let gold = policy().analyze_originals(&[&original], RECORDED_AT, &display(), vec![]).unwrap();
        gold.validate().unwrap();
        let links = gold
            .findings
            .iter()
            .filter(|row| row.finding.check == "deadlocks")
            .map(|row| row.inputs.as_slice())
            .collect::<Vec<_>>();
        assert_eq!(links.len(), 2);
        let groups = gold.findings.iter().filter_map(|row| row.finding.facts.deadlock_group.as_ref());
        let mut tables: Vec<_> = groups.map(|group| group.objects.join(" ")).collect();
        tables.sort();
        assert_eq!(tables, ["dbo.Invoices", "dbo.Orders"]);
        assert!(links.contains(&invoices.as_slice()));
        assert!(links.contains(&orders.as_slice()));
        original.rows.rotate_left(1);
    }
}

#[test]
fn retained_deadlocks_keep_observed_graphs_without_claiming_a_complete_count_over_a_gap() {
    let buffer = complete_deadlock_history("2020-01-01T11:56:00Z");
    let mut proof = buffer.projection();
    let complete = replay_deadlocks(&proof);
    proof.rows.pop();
    let gaps = [culprit_protocol::EvidenceGap {
        stream: Some(TelemetryStream::DeadlockEvents),
        batch_id: None,
        row_ordinal: Some(2),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    proof.gaps = &gaps;
    let partial = replay_deadlocks(&proof);
    assert_eq!(partial.deadlocks.len(), 1);
    assert_eq!(partial.deadlocks[0].id, complete.deadlocks[0].id);
    assert!(partial.recent_only);
    assert_eq!(partial.note.as_deref(), Some("Some deadlocks may be missing from the retained history."));
    let report = retained_projection_report(&proof).unwrap();
    let coverage = report.snapshot.source_outcome(culprit_model::coverage::sources::DEADLOCKS).unwrap();
    assert_eq!(coverage.state, SourceState::Partial);
    assert_eq!(
        coverage.reason.as_ref().and_then(culprit_model::LocalizedText::source),
        Some(&culprit_model::message!("engine.collected_resources.incomplete_read"))
    );
}

#[test]
fn shared_and_database_deadlock_captures_project_both_gold_incidents_and_database_findings() {
    let instance = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("sql-host").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("sql-host\\PROD").qualified("kind", "sql-server-instance"),
    };
    let shared_source = CollectionDescription {
        target: CollectionTarget::Shared(instance.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(instance),
            epoch: Some(digest(b"system-health-epoch-v3")),
        },
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: "2020-01-01T11:00:00Z".into(),
            until: "2020-01-01T12:00:00Z".into(),
            observed_at: "2020-01-01T12:00:01Z".into(),
            retained_from: None,
            history_complete: false,
            read_until: None,
            next: None,
            unavailable_error: None,
        }),
    };
    assert_eq!(
        diagnostic_original_input_qualification(Some(&shared_source)),
        DiagnosticInputQualification::Qualified { source: DiagnosticSourceKind::Deadlocks }
    );
    let shared_buf =
        RetainedCaptureBuffer::new(shared_source, "shared-deadlock-capture-1", vec![sample_deadlock_record()]);
    let shared_basis = shared_buf.projection();
    let diag_buf = diagnosed(&shared_basis);
    let diag_projection = diag_buf.projection();
    let shared_display = DerivedDisplayContext {
        connection_alias: "Approved instance alias".into(),
        environment: None,
        database_name: None,
    };
    let incident_gold =
        policy().analyze_originals(&[&diag_projection, &shared_basis], RECORDED_AT, &shared_display, vec![]).unwrap();
    incident_gold.validate().unwrap();
    assert_eq!(incident_gold.incidents.len(), 1);
    let incident = &incident_gold.incidents[0];
    assert!(incident.victim_summary.contains("dbo.Orders"), "{}", incident.victim_summary);
    assert!(incident.claimed().contains("IX_Orders_CustomerId"));
    assert!(incident.only(DerivedParticipantRole::Ended).sql().is_some());
    let both = incident.with(DerivedParticipantRole::IntermediateBlocker);
    assert!(both.len() == 2 && both.iter().all(|one| one.is_in_ring()), "each held what the other needed");
    assert!(incident.blames_no_statement());
    assert_eq!(incident.case.status, DerivedAttributionStatus::Ring);

    let (base_db, _) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let db_source = CollectionDescription {
        target: base_db.target,
        partition: SourcePartition::Target,
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: "2020-01-01T11:00:00Z".into(),
            until: "2020-01-01T12:00:00Z".into(),
            observed_at: "2020-01-01T12:00:01Z".into(),
            retained_from: None,
            history_complete: false,
            read_until: None,
            next: None,
            unavailable_error: None,
        }),
    };
    assert_eq!(
        diagnostic_original_input_qualification(Some(&db_source)),
        DiagnosticInputQualification::Qualified { source: DiagnosticSourceKind::Deadlocks }
    );
    let db_buf = RetainedCaptureBuffer::new(db_source, "db-deadlock-capture-1", vec![sample_deadlock_record()]);
    let db_basis = db_buf.projection();
    let report = replay_deadlocks(&db_basis);
    assert!(report.recent_only);
    let note = report.note.unwrap();
    assert_eq!(note.text(), "Some deadlocks may be missing from the retained history.");
    let finding_gold = policy().analyze_originals(&[&db_basis], RECORDED_AT, &display(), vec![]).unwrap();
    finding_gold.validate().unwrap();
    let deadlock_finding =
        finding_gold.findings.iter().find(|row| row.finding.check == "deadlocks").expect("deadlocks finding");
    assert_eq!(deadlock_finding.inputs, vec![db_basis.reference(0).unwrap()]);
    assert!(deadlock_finding.finding.caveats.contains(&note.to_string()));
}

#[tokio::test]
async fn retained_database_waits_preserve_measured_zero_and_sort_exactly_before_display() {
    let source = mssql_database_base(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
        vec![StateSourceCoverage::collected(source_id::WAITS.into(), 4)],
        4,
    );
    let records = [
        ("ALPHA_WAIT", 9007199254740992, 7),
        ("ZETA_WAIT", 9007199254740993, 0),
        ("BETA_WAIT", 9007199254740992, 2),
        ("LAZYWRITER_SLEEP", 9907199254740993, 9),
    ]
    .into_iter()
    .map(|(name, total, tasks)| {
        TelemetryRecord::WaitCounter(WaitCounterObservation {
            mechanism: None,
            source: source_id::WAITS.into(),
            wait_type: name.into(),
            scope: MeasurementScope::Database,
            reset: ResetMarker::Unknown,
            waiting_tasks_count: culprit_model::Counter::new(tasks),
            wait_time_ms: culprit_model::Counter::new(total),
            signal_wait_time_ms: Counter::new(0),
            max_wait_time_ms: Counter::new(0),
        })
    })
    .collect();
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let report = retained_operational_report(&capture).unwrap();
    let waits = &report.snapshot.waits;
    assert_eq!(
        waits.iter().map(|wait| wait.wait_type.as_deref().unwrap()).collect::<Vec<_>>(),
        ["ZETA_WAIT", "ALPHA_WAIT", "BETA_WAIT"]
    );
    assert_eq!(waits[0].tasks, Some(0.0));
    let native = report.snapshot.pressure.as_ref().unwrap().native.wait_counters.as_ref().unwrap();
    assert_eq!(native.observations.len(), 4);
    assert_eq!(
        native.observations.iter().find(|row| row.wait_type == "ZETA_WAIT").unwrap().wait_time_ms,
        Counter::new(9_007_199_254_740_993)
    );
}

#[tokio::test]
async fn database_wait_counters_capture_synthesizes_sync_stats_refresh_in_gold() {
    let source = mssql_database_base(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
        vec![StateSourceCoverage::collected(source_id::WAITS.into(), 2)],
        2,
    );
    let records = vec![
        TelemetryRecord::WaitCounter(WaitCounterObservation {
            mechanism: None,
            source: source_id::WAITS.into(),
            wait_type: "WAIT_ON_SYNC_STATISTICS_REFRESH".into(),
            scope: MeasurementScope::Database,
            reset: ResetMarker::Unknown,
            waiting_tasks_count: Counter::new(18),
            wait_time_ms: Counter::new(12_000),
            signal_wait_time_ms: Counter::new(120),
            max_wait_time_ms: Counter::new(2400),
        }),
        TelemetryRecord::WaitCounter(WaitCounterObservation {
            mechanism: None,
            source: source_id::WAITS.into(),
            wait_type: "SLEEP_TASK".into(),
            scope: MeasurementScope::Database,
            reset: ResetMarker::Unknown,
            waiting_tasks_count: Counter::new(500),
            wait_time_ms: Counter::new(900_000),
            signal_wait_time_ms: Counter::new(10),
            max_wait_time_ms: Counter::new(5000),
        }),
    ];
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    let finding = output
        .findings
        .iter()
        .find(|row| row.finding.check == "sync-stats-refresh")
        .expect("sync-stats-refresh synthesized from database WaitCounters capture");
    assert_eq!(finding.finding.facts.cause, Some(culprit_model::finding::FindingCause::SynchronousStatisticsRefresh));
    let mut original = capture.verified_original().unwrap();
    let expected = [original.reference(0).unwrap()];
    assert_eq!(finding.inputs, expected);
    assert_eq!(finding.guidance, DerivedGuidance::HistoricalRequiresFreshVerification);

    original.rows.reverse();
    let reversed = policy().analyze_originals(&[&original], RECORDED_AT, &display(), vec![]).unwrap();
    reversed.validate().unwrap();
    let replayed = reversed.findings.iter().find(|row| row.finding.check == "sync-stats-refresh").unwrap();
    assert_eq!(replayed.inputs, expected);
}

fn azure_backup_input(records: u32) -> (DatabaseIdentity, CollectionDescription, MssqlBackupHistoryObservation) {
    let mut azure_db = DatabaseIdentity::server(engine_ids::MSSQL, "AppDb", "sql.database.windows.net", 1433, None);
    azure_db.incarnation = Some("11111111-2222-3333-4444-555555555555".into());
    let scope = MssqlBackupHistoryScope {
        profile: MssqlBackupHistoryProfile::AzureSqlDatabase,
        database_id: 5,
        native_database: NativeIdentity::new("11111111-2222-3333-4444-555555555555")
            .qualified("kind", "azure-sql-logical-database")
            .qualified("physical_database_guid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        hyperscale: Some(false),
    };
    let backup_source = CollectionDescription {
        target: CollectionTarget::Database(azure_db.clone()),
        partition: SourcePartition::Target,
        source: MSSQL_BACKUP_HISTORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory)),
                observed_from: "2026-03-25T12:00:00Z".into(),
                observed_until: "2026-03-25T12:00:01Z".into(),
                records,
                sources: vec![StateSourceCoverage::observed(MSSQL_BACKUP_HISTORY_SOURCE.into(), records, false)],
            },
            header: None,
            scope: Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::BackupHistoryScope {
                    scope: Box::new(scope.clone()),
                    database_writable: true,
                },
            )),
        },
    };
    let backup_obs = MssqlBackupHistoryObservation {
        context: backup_history::recorded_context(&backup_source).unwrap(),
        scope,
        observed_at: "2026-03-25T12:00:00Z".into(),
        position: 1,
        record: MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
            backup_file_id: "20000000-0000-0000-0000-000000000002".into(),
            logical_database_id: "11111111-2222-3333-4444-555555555555".into(),
            physical_database_name: "phys-db".into(),
            logical_server_name: "sql".into(),
            logical_database_name: "AppDb".into(),
            started_without_offset: "2026-03-01T01:00:00.0000000".into(),
            finished_without_offset: "2026-03-01T01:15:00.0000000".into(),
            backup_type: MssqlBackupType::Database,
            in_retention: true,
        })),
    };
    (azure_db, backup_source, backup_obs)
}

fn backup_history_row(backup_obs: MssqlBackupHistoryObservation) -> TelemetryRecord {
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        MSSQL_BACKUP_HISTORY_SOURCE,
        backup_obs.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlBackupHistory(Box::new(backup_obs)),
        )),
    ))
}

#[test]
fn captured_backup_metadata_explains_its_native_retention_limit() {
    let (_, source, point) = azure_backup_input(1);
    let buffer = RetainedCaptureBuffer::new(source, "backup-coverage", vec![backup_history_row(point)]);
    let report = retained_projection_report(&buffer.projection()).unwrap();
    assert!(report.snapshot.posture().unwrap().last_full_backup_days.is_some());
    let coverage = report.snapshot.source_outcome(MSSQL_BACKUP_HISTORY_SOURCE).unwrap();
    assert_eq!(coverage.state, SourceState::Partial);
    assert_eq!(
        coverage.reason.as_ref().and_then(culprit_model::LocalizedText::source),
        Some(&culprit_model::message!("view.backup_history.limit.retained"))
    );
}

/// A history that was cleaned up, or that another replica keeps, looks the same as one of a database without backups.
#[test]
fn an_empty_backup_history_never_becomes_the_age_of_a_backup() {
    let (_, mut source, _) = azure_backup_input(0);
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::BackupHistoryScope {
                scope,
                ..
            })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    let created = "2025-03-25T12:00:00.0000000".to_owned();
    scope.native_database.qualifiers.insert("database_created_without_offset".into(), created);
    let retained = RetainedCaptureBuffer::new(source, "azure-no-backup", Vec::new());
    let report = retained_projection_report(&retained.projection()).unwrap();
    let posture = report.snapshot.posture().unwrap();
    assert_eq!(posture.last_full_backup_days, None);
    assert!(posture.days_without_full_backup.is_some_and(|days| days > 360.0));
    let found = report.findings.iter().find(|finding| finding.check == "backup-retention-short").unwrap();
    assert_eq!(found.severity, culprit_model::Severity::Medium);
    assert!(found.title.contains("has no usable full backup"), "{}", found.title);
}

#[test]
fn retained_backup_age_links_only_the_latest_eligible_full_backup() {
    let (_, source, full) = azure_backup_input(3);
    let dated = |position: u32, kind, day: &str| {
        let mut sample = full.clone();
        sample.position = position;
        let MssqlBackupRecord::AzureSqlDatabase(record) = &mut sample.record else { unreachable!() };
        record.backup_type = kind;
        record.backup_file_id = format!("20000000-0000-0000-0000-{position:012}");
        record.started_without_offset = format!("{day}T01:00:00.0000000");
        record.finished_without_offset = format!("{day}T01:15:00.0000000");
        backup_history_row(sample)
    };
    let mut records = vec![
        dated(2, MssqlBackupType::Database, "2026-03-01"),
        dated(3, MssqlBackupType::Database, "2026-02-26"),
        dated(1, MssqlBackupType::DifferentialDatabase, "2026-03-24"),
    ];
    for position in [0, 2] {
        let retained = RetainedCaptureBuffer::new(source.clone(), "azure-mixed-backup", records.clone());
        let original = retained.projection();
        let gold = policy().analyze_originals(&[&original], "2026-03-25T12:02:00Z", &display(), vec![]).unwrap();
        gold.validate().unwrap();
        let stale = gold.findings.iter().find(|row| row.finding.check == "backup-retention-short").unwrap();
        assert_eq!(stale.finding.facts.cause, Some(culprit_model::finding::FindingCause::FullBackupAge));
        assert_eq!(stale.inputs, [original.reference(position).unwrap()]);
        records.reverse();
    }
}

/// What one read has of a database with a log backup every five minutes until noon: the last full backup, if there is
/// one, and the newest log backups. `part` says what the list promises about the rows that it lacks.
fn backups_beside_their_logs(full: Option<&str>, part: SourcePart) -> culprit_core::Report {
    const ROWS: u32 = 64;
    let (_, mut source, sample) = azure_backup_input(ROWS);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    let coverage = StateSourceCoverage::observed(MSSQL_BACKUP_HISTORY_SOURCE.into(), ROWS, false);
    snapshot.sources = vec![coverage.with_part(Some(part))];
    let logs = ROWS - u32::from(full.is_some());
    let log = |place: u32| {
        let minutes = 12 * 60 - 5 * place;
        (MssqlBackupType::Log, format!("2026-03-25T{:02}:{:02}:00.0000000", minutes / 60, minutes % 60))
    };
    let kept = (0..logs).map(log).chain(full.map(|time| (MssqlBackupType::Database, time.to_owned())));
    let records = kept.zip(1..).map(|((kind, finished), position)| {
        let mut sample = sample.clone();
        sample.position = position;
        let MssqlBackupRecord::AzureSqlDatabase(record) = &mut sample.record else { unreachable!() };
        record.backup_type = kind;
        record.backup_file_id = format!("20000000-0000-0000-0000-{position:012}");
        record.started_without_offset = finished.clone();
        record.finished_without_offset = finished;
        backup_history_row(sample)
    });
    let retained = RetainedCaptureBuffer::new(source, "backups-beside-their-logs", records.collect());
    retained_projection_report(&retained.projection()).unwrap()
}

/// A log backup every five minutes fills a list of 64 backups in a few hours, so the last full one has a place of its own.
#[test]
fn log_backups_hide_neither_a_full_backup_that_is_too_old_nor_one_from_yesterday() {
    let newest = || SourcePart::NewestOfEachKind;
    let judged = |full, part| {
        let report = backups_beside_their_logs(full, part);
        let assessment = CheckAssessment::unique(&report.assessments, "backup-retention-short").cloned();
        let found = report.findings.iter().find(|finding| finding.check == "backup-retention-short");
        (assessment.expect("the capture is for this check"), found.map(|finding| finding.severity))
    };
    let (yesterday, found) = judged(Some("2026-03-24T12:00:00.0000000"), newest());
    assert_eq!((yesterday.status, yesterday.reason.is_none(), found), (CheckStatus::Assessed, true, None));
    let (old, found) = judged(Some("2026-03-17T12:00:00.0000000"), newest());
    assert_eq!((old.status, found), (CheckStatus::Findings, Some(Severity::Medium)));

    // A list that promises nothing says itself that it was cut. Nobody may read that the backups weren't looked up.
    let (cut, found) = judged(None, SourcePart::FirstRows { of: None });
    assert_eq!((cut.status, found), (CheckStatus::Unavailable, None));
    let words = "Only the first 64 rows of database backup history were read. There are more.";
    assert_eq!(cut.reason.as_ref().map(culprit_model::LocalizedText::text), Some(words));
}

fn overdue_properties(database: &str) -> DatabasePropertiesObservation {
    DatabasePropertiesObservation {
        database: database.into(),
        native_database_id: "7".into(),
        catalog_database_id: "7".into(),
        catalog_created_without_offset: Some("2019-01-01T00:00:00".into()),
        local_replica_role: Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup {
            observed_at: "2020-01-01T12:00:00Z".into(),
        }),
        observed_at: "2020-01-01T12:00:00Z".into(),
        catalog_state: DatabasePropertyCode { code: Some(0), description: Some("ONLINE".into()) },
        user_access: DatabasePropertyCode { code: Some(0), description: Some("MULTI_USER".into()) },
        updateability: Some("READ_WRITE".into()),
        catalog_read_only: Some(false),
        in_standby: Some(false),
        collation: None,
        compatibility_level: Some(160),
        snapshot_isolation: DatabasePropertyCode { code: None, description: None },
        read_committed_snapshot: None,
        auto_shrink: None,
        auto_create_statistics: None,
        auto_update_statistics: None,
        auto_update_statistics_async: None,
        forced_parameterization: None,
        query_store_enabled: None,
        broker_enabled: None,
        page_verify: DatabasePropertyCode { code: Some(2), description: Some("CHECKSUM".into()) },
        recovery_model: DatabasePropertyCode { code: Some(1), description: Some("FULL".into()) },
        delayed_durability: DatabasePropertyCode { code: None, description: None },
        containment: DatabasePropertyCode { code: None, description: None },
        encrypted: None,
        ledger_enabled: None,
        change_feed_enabled: None,
        published: None,
        subscribed: None,
        merge_published: None,
        distributor: None,
        accelerated_recovery_enabled: None,
        last_good_checkdb_without_offset: Some("2019-11-15T00:00:00".into()),
        target_recovery_time_seconds: Some(60),
    }
}

#[tokio::test]
async fn retained_checkdb_age_requires_complete_writable_instance_scope() {
    let mut unexpected = Vec::new();
    for case in ["instance", "hyperscale-node", "partial", "unidentified", "unknown-writeability", "unknown-role"] {
        let complete = !matches!(case, "partial" | "unidentified");
        let mut source = mssql_database_base(
            SnapshotDataset::Operational,
            vec![StateSourceCoverage::observed(DATABASE_PROPERTIES_SOURCE.into(), 1, complete)],
            1,
        );
        let mut point = overdue_properties(&source.target.database().unwrap().database);
        let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
        match case {
            "hyperscale-node" => {
                let owner = member.as_mut().unwrap();
                owner.kind = SharedResourceKind::Node;
                owner.namespace = NativeIdentity::new("logical").qualified("kind", "azure-sql-logical-database");
                owner.native = NativeIdentity::new("replica").qualified("kind", "azure-sql-hyperscale-replica");
                point.local_replica_role = None;
            }
            "unidentified" => *member = None,
            "unknown-writeability" => point.updateability = None,
            "unknown-role" => point.local_replica_role = None,
            "instance" | "partial" => (),
            _ => unreachable!(),
        }
        let row = TelemetryRecord::Operational(culprit_core::Observation::sample(
            DATABASE_PROPERTIES_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::DatabaseProperties(Box::new(point)),
            )),
        ));
        assert!(source.partition_is_consistent());
        let capture = seal_operational(source, vec![row]).await;
        let result = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        result.validate().unwrap();
        let finding = result
            .findings
            .iter()
            .find(|row| row.finding.facts.cause == Some(culprit_model::finding::FindingCause::IntegrityCheckAge));
        if case == "instance" {
            let selected = finding.expect("qualified SQL Server instance");
            assert_eq!(selected.inputs, [capture.verified_original().unwrap().reference(0).unwrap()]);
        } else if finding.is_some() {
            unexpected.push(case);
        }
    }
    assert!(unexpected.is_empty(), "without authority for integrity advice: {unexpected:?}");
}

#[tokio::test]
async fn backup_history_and_database_properties_captures_synthesize_posture_findings_while_withholding_hyperscale_and_azure_checkdb()
 {
    // 1. Stale full backup on Azure SQL Database (non-Hyperscale) synthesizes `backup-retention-short`.
    let (azure_db, backup_source, backup_obs) = azure_backup_input(1);
    let backup_row = backup_history_row(backup_obs);
    let backup_buf = RetainedCaptureBuffer::new(backup_source, "azure-stale-backup-1", vec![backup_row]);
    let backup_proj = backup_buf.projection();
    let backup_gold = policy().analyze_originals(&[&backup_proj], "2026-03-25T12:02:00Z", &display(), vec![]).unwrap();
    backup_gold.validate().unwrap();
    let stale_finding = backup_gold
        .findings
        .iter()
        .find(|row| row.finding.check == "backup-retention-short")
        .expect("stale full backup finding synthesized");
    assert_eq!(stale_finding.finding.severity, Severity::High);
    assert_eq!(stale_finding.inputs, vec![backup_proj.reference(0).unwrap()]);

    // 2. Hyperscale backup history stays unmeasured (never false-flagged).
    let hs_scope = MssqlBackupHistoryScope {
        profile: MssqlBackupHistoryProfile::AzureSqlDatabase,
        database_id: 5,
        native_database: NativeIdentity::new("11111111-2222-3333-4444-555555555555")
            .qualified("kind", "azure-sql-logical-database")
            .qualified("physical_database_guid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        hyperscale: Some(true),
    };
    let hs_source = CollectionDescription {
        target: CollectionTarget::Database(azure_db.clone()),
        partition: SourcePartition::Target,
        source: MSSQL_BACKUP_HISTORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory)),
                observed_from: "2026-03-25T12:00:00Z".into(),
                observed_until: "2026-03-25T12:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::unavailable(
                    MSSQL_BACKUP_HISTORY_SOURCE.into(),
                    ErrorCode::Unsupported,
                    None,
                )],
            },
            header: None,
            scope: Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::BackupHistoryScope {
                    scope: Box::new(hs_scope),
                    database_writable: true,
                },
            )),
        },
    };
    let hs_buf = RetainedCaptureBuffer::new(hs_source, "azure-hyperscale-backup-1", vec![]);
    let hs_proj = hs_buf.projection();
    let hs_gold = policy().analyze_originals(&[&hs_proj], "2026-03-25T12:02:00Z", &display(), vec![]).unwrap();
    hs_gold.validate().unwrap();
    assert!(!hs_gold.findings.iter().any(|row| row.finding.check == "backup-retention-short"));

    // 3. Overdue DBCC CHECKDB on local SQL Server Operational capture synthesizes `integrity-check-overdue`,
    //    whereas Azure SQL Database (`SourcePartition::Target`) skips it.
    let props_obs = overdue_properties("AppDb");
    let local_source = mssql_database_base(
        SnapshotDataset::Operational,
        vec![StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1)],
        1,
    );
    let mut local_props = props_obs.clone();
    local_props.database = local_source.target.database().unwrap().database.clone();
    let local_row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        DATABASE_PROPERTIES_SOURCE,
        local_props.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::DatabaseProperties(Box::new(local_props)),
        )),
    ));
    let local_capture = seal_operational(local_source.clone(), vec![local_row.clone()]).await;
    let local_gold = policy().synthesize_captures(&local_capture, &[], RECORDED_AT, &display()).unwrap();
    local_gold.validate().unwrap();
    let overdue = local_gold
        .findings
        .iter()
        .find(|row| row.finding.check == "integrity-check-overdue")
        .expect("integrity-check-overdue synthesized on local SQL Server");
    assert_eq!(overdue.finding.severity, Severity::High);
    assert_eq!(overdue.finding.facts.cause, Some(culprit_model::finding::FindingCause::IntegrityCheckAge));
    assert_eq!(overdue.inputs, vec![local_capture.verified_original().unwrap().reference(0).unwrap()]);
    // The last check and the audit trail are both facts about the upkeep of a server, and only a scan reads the second.
    let audit = local_gold.description.finding_evaluations.checks.iter().find(|state| state.check == "audit-disabled");
    let audit = audit.expect("the check says why it can't judge");
    assert_eq!(audit.status, CheckStatus::Unavailable);
    assert_eq!(audit.reason, Some(culprit_model::t!("collection.only_live.no_saved_audit_trail")));

    let mut azure_props_source = local_source;
    azure_props_source.target = CollectionTarget::Database(azure_db);
    azure_props_source.partition = SourcePartition::Target;
    let mut azure_props = props_obs;
    azure_props.database = "AppDb".into();
    let azure_row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        DATABASE_PROPERTIES_SOURCE,
        azure_props.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::DatabaseProperties(Box::new(azure_props)),
        )),
    ));
    let azure_capture = seal_operational(azure_props_source, vec![azure_row]).await;
    let azure_gold = policy().synthesize_captures(&azure_capture, &[], RECORDED_AT, &display()).unwrap();
    azure_gold.validate().unwrap();
    assert!(
        !azure_gold.findings.iter().any(|row| row.finding.check == "integrity-check-overdue"),
        "Azure SQL Database must never synthesize integrity-check-overdue"
    );
    for saved in [&local_gold, &azure_gold] {
        let conclusive = saved.description.finding_evaluations.conclusive_checks(None);
        assert!(!conclusive.contains("audit-disabled"), "nobody read the setting, so nothing may show it as fine");
    }
}

#[test]
fn retained_deadlock_synthesis_classifies_once_and_strips_database_qualifiers() {
    let (base_db, _) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let db_source = CollectionDescription {
        target: base_db.target,
        partition: SourcePartition::Target,
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: "2020-01-01T11:00:00Z".into(),
            until: "2020-01-01T12:00:00Z".into(),
            observed_at: "2020-01-01T12:00:01Z".into(),
            retained_from: None,
            history_complete: false,
            read_until: None,
            next: None,
            unavailable_error: None,
        }),
    };
    let canary_db = "canary_retained_db";
    let event = culprit_protocol::DeadlockEvent {
        position: digest(b"retained-deadlock-pos"),
        file_id: digest(b"retained-deadlock-file"),
        file_offset: "100".into(),
        graph_ordinal: 0,
        at: "2020-01-01T11:30:00Z".into(),
        processes: vec![
            culprit_model::deadlock::DeadlockProcess {
                id: "p1".into(),
                session: Some("52".into()),
                victim: true,
                statement: Some("SELECT OrderTotal FROM dbo.Orders WHERE CustomerId = 42".into()),
                procedure: Some(format!("{canary_db}.dbo.sp_retained")),
                database: Some(canary_db.into()),
                wait_mode: Some("S".into()),
                ..Default::default()
            },
            culprit_model::deadlock::DeadlockProcess {
                id: "p2".into(),
                session: Some("67".into()),
                victim: false,
                statement: Some("UPDATE dbo.Orders SET Status = 'PAID' WHERE OrderId = 99".into()),
                database: Some(canary_db.into()),
                wait_mode: Some("X".into()),
                ..Default::default()
            },
        ],
        resources: vec![
            culprit_model::deadlock::DeadlockResource {
                id: "keylock1".into(),
                kind: "keylock".into(),
                object: Some(format!("{canary_db}.dbo.Orders")),
                index: Some("PK_Orders".into()),
                holders: vec![culprit_model::deadlock::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![culprit_model::deadlock::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
            culprit_model::deadlock::DeadlockResource {
                id: "keylock2".into(),
                kind: "keylock".into(),
                object: Some(format!("{canary_db}.dbo.Orders")),
                index: Some("IX_Orders_CustomerId".into()),
                holders: vec![culprit_model::deadlock::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![culprit_model::deadlock::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
        ],
        pattern: culprit_model::deadlock::DeadlockPattern::KeyLookup,
    };
    let db_buf = RetainedCaptureBuffer::new(db_source, "db-deadlock-canary-1", vec![TelemetryRecord::Deadlock(event)]);
    let TelemetryRecord::Deadlock(retained) = &db_buf.exported[0].record else { panic!("expected retained graph") };
    assert!(retained.processes.iter().all(|process| process.database.as_deref() == Some(canary_db)));
    let db_basis = db_buf.projection();
    let finding_gold = policy().analyze_originals(&[&db_basis], RECORDED_AT, &display(), vec![]).unwrap();
    finding_gold.validate().unwrap();
    let deadlock_finding =
        finding_gold.findings.iter().find(|row| row.finding.check == "deadlocks").expect("deadlocks finding");
    let json = serde_json::to_string(&deadlock_finding).unwrap();
    let table = format!("{canary_db}.dbo.Orders");
    assert!(json.contains(&table), "a stored deadlock finding names its table: {json}");

    // Exercise the incident explanation path (`explanations.rs:527`) on the same canary deadlock capture (R47a-M3).
    let expected_rcsi = format!(
        "{}[{canary_db}]{}",
        culprit_mssql_portable::advice_fragments::ALTER_DATABASE.as_str(),
        culprit_mssql_portable::advice_fragments::SET_RCSI_WITH_ROLLBACK.as_str(),
    );
    let incident_explanation =
        culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in(
            &db_basis,
            0,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
    let mut repeated_stream = db_basis.clone();
    repeated_stream.streams.push(repeated_stream.streams[0]);
    assert!(
        culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in(
            &repeated_stream,
            0,
            &culprit_portable_roster::builtin_roster(),
        )
        .is_err()
    );
    let reference = db_basis.reference(0).unwrap();
    let [victim, other] = incident_explanation.participants.entries.as_slice() else { panic!("two took part") };
    assert!(victim.is(DerivedParticipantRole::Ended) && !other.is(DerivedParticipantRole::Ended));
    assert!(incident_explanation.blames_no_statement());
    for participant in [victim, other] {
        assert!(participant.receipts().count() > 0 && participant.receipts().all(|receipt| *receipt == reference));
        assert!(participant.sql().is_some());
    }
    let victim_summary =
        incident_explanation.victim_summary.as_ref().map(|message| message.render()).unwrap_or_default();
    assert!(victim_summary.contains(&table), "an incident explanation names the table: {victim_summary}");
    let action = incident_explanation.action.as_ref().map(|message| message.render()).unwrap_or_default();
    assert!(action.contains(&expected_rcsi), "incident explanation lost RCSI SQL ({expected_rcsi}): {action}");
    let mechanism = incident_explanation.claimed();
    assert!(!mechanism.contains(canary_db), "incident explanation mechanism leaked db: {mechanism}");
    let verify = incident_explanation.verify.as_ref().map(|message| message.render()).unwrap_or_default();
    assert!(!verify.contains(canary_db), "incident explanation verify leaked db: {verify}");
    for limitation in &incident_explanation.limitations {
        let limitation = limitation.render();
        assert!(!limitation.contains(canary_db), "incident explanation limitation leaked db: {limitation}");
    }
    for participant in [victim, other] {
        assert_eq!(participant.sightings[0].database.as_deref(), Some(canary_db), "the server says where it ran");
    }
}
