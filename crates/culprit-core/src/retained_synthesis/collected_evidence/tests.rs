use super::{
    AnalysisOrigin, AnalysisPolicy, DeliveryProblem, EvidenceGap, OriginalProjection, Result, RetainedAccess, Roster,
    SourceState, analyze_catalog_originals, analyze_catalog_originals_in, analyze_in, analyze_operational_original_in,
    analyze_original_for_findings, analyze_original_with_catalogs_in, catalogs, operational, settings, snapshot,
    source_id, statement_counters,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::evidence::test_support;
use crate::evidence::test_support::ReadOnlyFixture;
use crate::retained_synthesis::collected_evidence::window_fixture;
use crate::{EngineId, telemetry::*};
use culprit_evidence::analytical::evidence::*;
use std::sync::Arc;

use super::window_fixture::{capture_selected, capture_selected_with_budget, fixture_until, read_selected_fixture};

async fn capture_selected_for_foreign_owner_refusal(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    let until = fixture_until(at);
    let fixture = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(source, rows, sequence, at, &until).await;
    read_selected_fixture(fixture, families, EvidenceReadBudget::default()).await
}

#[tokio::test]
async fn the_cache_archive_reports_the_recorded_child_source() {
    let (source, rows) = test_support::completed_spill_evidence_cases()
        .into_iter()
        .find(|case| case.name == "recorded_spills")
        .unwrap()
        .runtime;
    assert_eq!(source.source, CACHED_RUNTIME_READ_SOURCE);
    let native_sources = source.observation.snapshot().unwrap().sources.clone();
    let archive =
        capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let replay = crate::retained_synthesis::collected_resources::completed_spills(&archive, None).unwrap();
    let [original] = native_sources.as_slice() else { panic!("expected one native read") };
    let [outcome] = replay.report.sources.as_slice() else { panic!("expected the native read's coverage") };
    assert_eq!(outcome.source, original.source.as_str());
    assert_eq!(outcome.state, SourceState::Collected);
    assert_eq!(replay.report.observed_rows, 1);
}

#[tokio::test]
async fn captured_property_reports_keep_their_words_and_require_the_original_owner() {
    let (source, rows) = test_support::database_properties_evidence(test_support::DatabasePropertiesCase::Exact);
    let archive =
        capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let full = culprit_portable_roster::builtin_roster();
    let legacy = crate::retained_synthesis::collected_resources::database_properties_in(
        &archive,
        &culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap(),
    )
    .unwrap();
    let scoped = crate::retained_synthesis::collected_resources::database_properties_in(&archive, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&scoped).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let error =
        crate::retained_synthesis::collected_resources::database_properties_in(&archive, &excluded).unwrap_err();
    assert_eq!(error.code, crate::ErrorCode::InvalidInput);
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("mssql"));
}

#[tokio::test]
async fn registering_native_ids_does_not_add_unavailable_sources_to_unrelated_archives() {
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let mssql_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let postgres_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let full_roster = culprit_portable_roster::builtin_roster();
    let (source, rows) = test_support::backup_history_evidence(test_support::BackupHistoryCase::MsdbNative);
    let mssql = capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let backup = analyze_operational_original_in(
        &mssql.verified_original().unwrap(),
        &catalogs::CatalogContext::default(),
        &pipeline,
        &mssql_roster,
        mssql_roster.require(&crate::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let (source, rows) = test_support::settings_finding_evidence(test_support::SettingsFindingCase::Enabled);
    let postgres =
        capture_selected(source, rows, 2, "2020-01-01T12:00:00Z", &[EvidenceFamily::SettingObservations]).await;
    let settings = settings::analyze_settings_original_impl(
        &postgres.verified_original().unwrap(),
        &pipeline,
        RetainedAccess::resolve(&postgres_roster, crate::engine_ids::POSTGRES).unwrap(),
    )
    .unwrap();
    let settings_full = settings::analyze_settings_original_impl(
        &postgres.verified_original().unwrap(),
        &pipeline,
        RetainedAccess::resolve(&full_roster, crate::engine_ids::POSTGRES).unwrap(),
    )
    .unwrap();

    let backup_posture = [(crate::POSTURE_SOURCE, SourceState::Collected)];
    for (report, roster, engine, native, state, expected_extra) in [
        (
            backup.report,
            &mssql_roster,
            crate::engine_ids::MSSQL,
            MSSQL_BACKUP_HISTORY_SOURCE,
            SourceState::Partial,
            backup_posture.as_slice(),
        ),
        (
            settings.report,
            &postgres_roster,
            crate::engine_ids::POSTGRES,
            source_id::SETTINGS,
            SourceState::Collected,
            &[],
        ),
        (
            settings_full.report,
            &full_roster,
            crate::engine_ids::POSTGRES,
            source_id::SETTINGS,
            SourceState::Collected,
            &[],
        ),
    ] {
        crate::ResolvedReport::resolve(&report, roster).unwrap();
        let snapshot = &report.snapshot;
        assert_eq!(snapshot.server.engine, engine);
        assert_eq!(snapshot.source_outcome(native).unwrap().state, state);
        let owns_sections = engine == crate::engine_ids::MSSQL;
        for id in [
            DATABASE_PROPERTIES_SOURCE,
            INSTANCE_RESOURCES_SOURCE,
            source_id::MEMORY_CLERKS,
            source_id::PERFORMANCE_COUNTERS,
            source_id::SUSPECT_PAGES,
        ] {
            let expected = owns_sections.then_some(SourceState::Unavailable);
            assert_eq!(snapshot.source_outcome(id).map(|row| row.state), expected, "{id}");
        }
        let declared = crate::native_spec(roster.require(&engine).unwrap()).archive_placeholder_sources();
        let expected: Vec<_> = declared.iter().copied().chain(expected_extra.iter().map(|(id, _)| *id)).collect();
        let actual: Vec<_> = snapshot.sources.iter().map(|outcome| outcome.source.as_str()).collect();
        assert_eq!(actual, expected, "{engine:?} archive sources");
        for (id, state) in expected_extra {
            assert_eq!(snapshot.source_outcome(id).unwrap().state, *state);
        }
        let sections = &report.sections;
        assert_eq!(sections.database_properties().is_some(), owns_sections);
        assert_eq!(sections.memory_clerks().is_some(), owns_sections);
        assert_eq!(sections.instance_resources().is_some(), owns_sections);
        assert_eq!(sections.performance_counters().is_some_and(|reports| !reports.is_empty()), owns_sections);
        assert_eq!(sections.section(source_id::SUSPECT_PAGES).is_some(), owns_sections);
    }
}

#[tokio::test]
async fn sql_server_suspect_pages_archive_keeps_selected_evidence_distinct_from_scan_coverage() {
    use test_support::SuspectPageHistoryCase;
    for (index, case) in std::iter::once(None).chain(SuspectPageHistoryCase::ALL.into_iter().map(Some)).enumerate() {
        let (source, rows) =
            test_support::suspect_page_history_evidence(case.unwrap_or(SuspectPageHistoryCase::Denied));
        let archive = capture_selected(
            source.clone(),
            rows.clone(),
            411 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        test_support::assert_suspect_page_history_capture(&archive, &source, &rows);
        assert!(matches!(&source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
        if let Some(case) = case {
            let selected = crate::retained_synthesis::collected_resources::suspect_pages(&archive).unwrap();
            let kind = crate::LocalCaptureAnalysisKind::Mssql(
                crate::local_capture_analysis::MssqlCaptureAnalysis::SuspectPages,
            );
            let roster = culprit_portable_roster::builtin_roster();
            let meaning = super::native_operations::NativeMeaning::default();
            let (context, report) = crate::retained_synthesis::collected_resources::explain_operational_in(
                &archive, kind, &roster, &meaning,
            )
            .unwrap();
            let crate::LocalSnapshotReport::Mssql(crate::local_capture_analysis::MssqlSnapshotReport::SuspectPages(
                section,
            )) = report
            else {
                panic!("unexpected selected report");
            };
            assert_eq!(serde_json::to_value(&*section).unwrap(), serde_json::to_value(&*selected.report).unwrap());
            assert_eq!(context.capture_manifest_sha256, selected.context.capture_manifest_sha256);
            assert_eq!(context.read_gaps, selected.context.read_gaps);
            assert_eq!(context.metrics, selected.context.metrics);
            assert!(meaning.for_original(&source).unwrap().is_none());
            assert_eq!(selected.context.source, source);
            assert_eq!(&selected.context.capture, archive.capture());
            assert_eq!(selected.context.records.len(), rows.len());
            let provenance = &selected.report.header.provenance;
            assert_eq!(provenance.engine, crate::engine_ids::MSSQL);
            assert!(provenance.scan_id.is_none());
            let native = source.observation.snapshot().unwrap();
            assert_eq!(provenance.taken_at, culprit_model::UtcInstant::parse(&native.observed_until).unwrap());
            case.assert_public_section(&serde_json::to_value(&*selected.report).unwrap(), archive.is_read_complete());
            continue;
        }

        let original = archive.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&crate::engine_ids::MSSQL).unwrap();
        let pipeline = culprit_core::analysis::Pipeline::builtin();
        let catalogs = catalogs::CatalogContext::default();
        let policy = AnalysisPolicy {
            analysis_key: "orders-retained-suspect-pages",
            pipeline: &pipeline,
            origin: AnalysisOrigin::RetainedInput,
            catalogs: &catalogs,
        };
        let database = original.source().target.database().unwrap().clone();
        let engine = RetainedAccess::bind(&roster, owner, database.engine.clone()).unwrap();
        let snapshot = snapshot(&original, database, None, false, &policy, engine).unwrap();
        assert!(snapshot.mssql_suspect_pages().is_none());
        let report = pipeline.run_admitted(snapshot, &roster, owner).unwrap();
        culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        let section = report.section(source_id::SUSPECT_PAGES).unwrap();
        assert_eq!(section.header.provenance.scan_id.as_deref(), Some(report.snapshot.id.as_str()));
        assert_eq!(section.header.status, culprit_core::SectionStatus::Unavailable);
        assert!(section.body.values.is_empty());
        assert!(section.header.observed_rows.is_none());
    }
}

#[tokio::test]
async fn original_observation_checks_native_dataset_and_siblings_before_admission() {
    use crate::retained_synthesis::checks_synthesis::explanations::original_observation_in;
    let (cleanup, cleanup_rows) = test_support::cleanup_evidence(test_support::CleanupCase::LocalSnapshotProtector);
    assert_eq!(cleanup.observation.snapshot().unwrap().dataset, SnapshotDataset::Cleanup);
    let (_, memory_rows) = test_support::memory_failure_evidence();
    let failures = test_support::native_failure_evidence_cases();
    let (mysql, mysql_rows) =
        failures.iter().find(|(source, _)| source.target.engine() == crate::engine_ids::MYSQL).unwrap();
    let (_, mssql_rows) =
        failures.iter().find(|(source, _)| source.target.engine() == crate::engine_ids::MSSQL).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();

    for (seq, source, rows, foreign, replace_selected) in
        [(401, &cleanup, &cleanup_rows, &memory_rows[0], true), (403, mysql, mysql_rows, &mssql_rows[0], false)]
    {
        let archive = |rows| {
            capture_selected(source.clone(), rows, seq, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples])
        };
        let valid = archive(rows.clone()).await;
        let valid = valid.verified_original().unwrap();
        let selected = if replace_selected {
            valid
                .records()
                .iter()
                .position(|row| row.row().record.operational().unwrap().source == source_id::OPEN_TRANSACTIONS)
                .unwrap()
        } else {
            0
        };
        original_observation_in(&valid, selected, &full).expect("a matching original can be presented");
        assert_owner_refusal(
            original_observation_in(&valid, selected, &excluding).err().unwrap(),
            &excluding,
            source.target.engine(),
        );

        let selected = &valid.records()[selected].row().record.operational().unwrap().key;
        let mut malformed = rows.clone();
        let position =
            rows.iter().position(|row| (row.operational().unwrap().key == *selected) == replace_selected).unwrap();
        let foreign = foreign.operational().unwrap();
        let original_source = malformed[position].operational().unwrap().source.clone();
        malformed[position] = TelemetryRecord::Operational(crate::Observation::sample(
            original_source,
            foreign.key.clone(),
            foreign.body.clone(),
        ));
        let capture = if replace_selected {
            // The selected replacement has the same owner and the wrong dataset.
            archive(malformed).await
        } else {
            capture_selected_for_foreign_owner_refusal(
                source.clone(),
                malformed,
                seq,
                "2020-01-01T12:00:00Z",
                &[EvidenceFamily::OperationalSamples],
            )
            .await
        };
        let original = capture.verified_original().unwrap();
        let key = if replace_selected { &foreign.key } else { selected };
        let selected =
            original.records().iter().position(|row| row.row().record.operational().unwrap().key == *key).unwrap();
        let expected = serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap();
        for roster in [&full, &excluding, &culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap()]
        {
            let error = original_observation_in(&original, selected, roster).err().expect("malformed original");
            assert_eq!(serde_json::to_value(error).unwrap(), expected);
        }
    }
}

#[tokio::test]
async fn request_and_task_replay_match_across_the_original_and_operational_views() {
    use crate::local_capture_analysis::{MssqlCaptureAnalysis as Kind, MssqlSnapshotReport as Report};
    use crate::retained_synthesis::collected_resources::{explain_operational_in, request_memory_in, task_space_in};
    let roster = culprit_portable_roster::builtin_roster();
    let cases = test_support::task_space_evidence_cases()
        .into_iter()
        .map(|point| (Kind::TaskSpace, point))
        .chain(test_support::request_memory_evidence_cases().into_iter().map(|point| (Kind::RequestMemory, point)));
    for (index, (kind, (source, rows))) in cases.enumerate() {
        let captured = capture_selected(
            source,
            rows,
            800 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        let (context, report) = explain_operational_in(
            &captured,
            crate::LocalCaptureAnalysisKind::Mssql(kind),
            &roster,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(context.capture_manifest_sha256, captured.capture_manifest_sha256());
        assert_eq!(context.records.len(), captured.records().len());
        match (kind, report) {
            (Kind::TaskSpace, crate::LocalSnapshotReport::Mssql(Report::TaskSpace(report))) => {
                let archived = task_space_in(&captured, &roster).unwrap();
                assert_eq!(archived.report, *report);
            }
            (Kind::RequestMemory, crate::LocalSnapshotReport::Mssql(Report::RequestMemory(report))) => {
                let archived = request_memory_in(&captured, &roster).unwrap();
                assert_eq!(archived.report, *report);
            }
            _ => panic!("unexpected retained report"),
        }
    }
}

#[tokio::test]
async fn standalone_empty_failure_and_memory_reports_are_bound_to_the_original_source() {
    use crate::local_capture_analysis::MssqlCaptureAnalysis;
    use crate::retained_synthesis::collected_resources::{memory_failures_in, native_failures_in, request_memory_in};

    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let (source, rows) = test_support::request_memory_evidence_cases()
        .into_iter()
        .find(|(source, rows)| {
            rows.is_empty() && source.observation.snapshot().unwrap().sources[0].state == SourceState::Empty
        })
        .unwrap();
    let archive = |source, rows| {
        capture_selected(source, rows, 419, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples])
    };
    let empty = archive(source.clone(), rows).await;
    let result = request_memory_in(&empty, &full).unwrap();
    assert!(result.report.entries.is_empty());
    assert_eq!(result.context.source, source);
    assert_owner_refusal(request_memory_in(&empty, &excluding).unwrap_err(), &excluding, crate::engine_ids::MSSQL);

    let kind = crate::LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::RequestMemory);
    let mut local =
        crate::retained_synthesis::original_projection::operational_read(&empty.verified_original().unwrap()).unwrap();
    let owner = full.require(&local.description.target.engine()).unwrap();
    assert!(matches!(
        crate::retained_synthesis::operational_reports::explain_in(kind, &local, owner, &full, &Default::default())
            .unwrap(),
        crate::LocalSnapshotReport::Mssql(crate::local_capture_analysis::MssqlSnapshotReport::RequestMemory(report))
            if report.entries.is_empty()
    ));
    let refused = crate::retained_synthesis::operational_reports::explain_in(
        kind,
        &local,
        owner,
        &excluding,
        &Default::default(),
    )
    .unwrap_err();
    assert_owner_refusal(refused, &excluding, crate::engine_ids::MSSQL);
    let CollectionTarget::Database(target) = &mut local.description.target else { panic!("database read") };
    target.engine = crate::engine_ids::POSTGRES;
    if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut local.description.partition {
        member.engine = crate::engine_ids::POSTGRES;
    }
    let foreign = capture_selected_for_foreign_owner_refusal(
        local.description,
        vec![],
        419,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let foreign =
        crate::retained_synthesis::original_projection::operational_read(&foreign.verified_original().unwrap())
            .unwrap();
    assert_eq!(
        crate::retained_synthesis::operational_reports::explain_in(
            kind,
            &foreign,
            full.require(&foreign.description.target.engine()).unwrap(),
            &full,
            &Default::default(),
        )
        .unwrap_err()
        .detail,
        DeliveryProblem::Integrity.error().detail,
    );

    let (memory, _) = test_support::memory_failure_evidence();
    let (failure, _) = test_support::native_failure_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == crate::engine_ids::MSSQL)
        .unwrap();
    for (mut source, analyze) in
        [(memory, memory_failures_in as fn(&EvidenceCapture, &Roster) -> _), (failure, native_failures_in)]
    {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("native read") };
        snapshot.records = 0;
        snapshot.sources[0] = StateSourceCoverage::unavailable(
            snapshot.sources[0].source.clone(),
            crate::ErrorCode::PermissionDenied,
            None,
        );
        let empty = archive(source.clone(), vec![]).await;
        let report = analyze(&empty, &full).unwrap();
        assert!(report.report.entries.is_empty());
        assert_eq!(report.context.source, source);
        assert_owner_refusal(analyze(&empty, &excluding).unwrap_err(), &excluding, crate::engine_ids::MSSQL);
    }
}

struct NeverPrepare;
impl culprit_core::analysis::Prepare for NeverPrepare {
    fn name(&self) -> &str {
        "refused-original"
    }

    fn prepare_in_roster(&self, _: &mut Snapshot, _: crate::EngineAccess, _: &crate::Roster) -> crate::Result<()> {
        panic!("an excluded original reached the analysis pipeline");
    }
}

fn assert_owner_refusal(error: crate::Error, roster: &Roster, engine: EngineId) {
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn scoped_query_and_catalog_replay_refuse_before_running_the_pipeline() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let queries = capture_selected(
        source,
        rows,
        301,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let (source, rows) = test_support::table_storage_evidence(test_support::TableStorageCase::Rowstore);
    let catalog =
        capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let original = catalog.verified_original().unwrap();
    let engine = catalog.source().target.engine();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&engine).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let legacy = analyze_catalog_originals(&original, &[&original], &pipeline).unwrap();
    let admitted = analyze_catalog_originals_in(&original, &[&original], &pipeline, &full, owner).unwrap();
    assert_eq!(serde_json::to_vec(&legacy.report).unwrap(), serde_json::to_vec(&admitted.report).unwrap());
    assert_eq!(serde_json::to_vec(&legacy.limitations).unwrap(), serde_json::to_vec(&admitted.limitations).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let pipeline = pipeline.with_prepare(Arc::new(NeverPrepare));
    let error = analyze_in(&queries, None, &pipeline, &excluded).unwrap_err();
    assert_owner_refusal(error, &excluded, queries.source().target.engine());
    let Err(error) = analyze_catalog_originals_in(&original, &[&original], &pipeline, &excluded, owner) else {
        panic!("catalog owner must be admitted by the operation roster")
    };
    assert_owner_refusal(error, &excluded, engine);
}

#[tokio::test]
async fn scoped_blocking_and_cached_plans_bind_the_original_before_interpretation() {
    let (source, rows) = test_support::blocking_evidence(test_support::BlockingCase::Matched);
    let activity =
        capture_selected(source, rows, 303, "2020-01-01T12:00:00Z", &[EvidenceFamily::ActivityObservations]).await;
    let (source, rows) = test_support::object_definition_retained_input_evidence();
    let cached = capture_selected_with_budget(
        source,
        rows,
        304,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    )
    .await;
    use crate::retained_synthesis::collected_resources::{blocking_in, cached_plans, cached_plans_in};
    let full = culprit_portable_roster::builtin_roster();
    let owner = activity.source().target.engine();
    let subset = culprit_portable_roster::builtin_subset(&[owner]).unwrap();
    let legacy = blocking_in(&activity, &subset).unwrap();
    let admitted = blocking_in(&activity, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&admitted).unwrap());
    let legacy = cached_plans(&cached).unwrap();
    assert!(legacy.report.entries.iter().any(|entry| entry.plan.is_some()));
    let admitted = cached_plans_in(&cached, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&admitted).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    assert_owner_refusal(blocking_in(&activity, &excluded).unwrap_err(), &excluded, activity.source().target.engine());
    assert_owner_refusal(cached_plans_in(&cached, &excluded).unwrap_err(), &excluded, cached.source().target.engine());
}

fn snapshot_source(
    target: CollectionTarget,
    source: &str,
    dataset: SnapshotDataset,
    records: u32,
) -> CollectionDescription {
    CollectionDescription {
        target,
        partition: SourcePartition::Target,
        source: source.into(),
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::observed(source.into(), records, true)],
        }),
        continuity: SourceContinuity::Unverified,
    }
}

#[tokio::test]
async fn standalone_catalog_keeps_tables_with_an_unqualified_partial_companion() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders-owner".into());
    let target: CollectionTarget = pg.into();
    let tables = snapshot_source(target.clone(), "native-tables", SnapshotDataset::Tables, 1);
    let table = crate::Observation::from_counters(
        tables.source.clone(),
        NativeCounterSet {
            identity: NativeIdentity::new("orders"),
            scope: crate::MeasurementScope::Database,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [("schema_name".into(), "public".into()), ("table_name".into(), "orders".into())].into(),
        },
    )
    .unwrap();
    let tables = capture_selected(
        tables,
        vec![TelemetryRecord::Operational(table)],
        434,
        "2020-01-01T11:01:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let mut columns = snapshot_source(target.clone(), "native-columns", SnapshotDataset::Columns, 0);
    columns.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    let SourceObservation::Snapshot { snapshot, .. } = &mut columns.observation else { panic!("catalog") };
    snapshot.sources = vec![StateSourceCoverage::observed(columns.source.clone(), 0, false)];
    assert!(columns.partition_is_consistent());
    assert!(!columns.partition.is_qualified());
    let partial =
        capture_selected(columns, vec![], 435, "2020-01-01T11:00:00Z", &[EvidenceFamily::ObjectDefinitions]).await;
    let qualified = column_catalog(target, "order_id", 436).await;
    let tables = tables.verified_original().unwrap();
    let partial = partial.verified_original().unwrap();
    let qualified = qualified.verified_original().unwrap();
    let mut inconsistent_source = partial.source().clone();
    inconsistent_source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: crate::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("other-instance"),
            native: NativeIdentity::new("other-process"),
        }),
        epoch: None,
    };
    assert!(!inconsistent_source.partition_is_consistent());
    // The writer cannot seal an inconsistent partition. Exercise the reader's structural gate
    // with an authenticated receipt whose decoded header has been substituted.
    let inconsistent = HeaderOnlyOriginal(&partial, Some(&inconsistent_source));
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let tables_only = analyze_catalog_originals(&tables, &[&tables], &pipeline).unwrap();
    assert_eq!(tables_only.report.snapshot.tables[0].name, "orders");
    let expected_report = digest(&serde_json::to_vec(&tables_only.report).unwrap());
    let full = culprit_portable_roster::builtin_roster();
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    for (roster, matches_saved_catalog) in [(&full, true), (&narrow, false)] {
        let owner = roster.require(&crate::engine_ids::POSTGRES).unwrap();
        let primary_only = analyze_catalog_originals_in(&tables, &[&tables], &pipeline, roster, owner).unwrap();
        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &partial];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.issues(), [crate::DerivedContextIssue::UnqualifiedCatalogScope]);
        assert_eq!(context.inputs(), [0]);
        assert_eq!(context.projected_datasets(), [SnapshotDataset::Tables]);
        let analysis = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).unwrap();
        assert_eq!(analysis.issues, context.issues());
        assert!(analysis.companion_inputs.is_empty());
        let report = digest(&serde_json::to_vec(&analysis.report).unwrap());
        assert_eq!(report, digest(&serde_json::to_vec(&primary_only.report).unwrap()));
        if matches_saved_catalog {
            assert_eq!(report, expected_report);
        }

        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &qualified];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.inputs(), [0, 1]);
        assert!(context.issues().is_empty());
        let analysis = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).unwrap();
        assert_eq!(analysis.companion_inputs, [1]);
        assert_eq!(analysis.report.snapshot.columns[0].name, "order_id");

        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &inconsistent];
        let expected = Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity));
        let error = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).err().unwrap();
        assert_eq!(error.detail, expected);
        let error = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).err().unwrap();
        assert_eq!(error.detail, expected);
    }
}

async fn column_catalog(target: CollectionTarget, column: &str, sequence: u64) -> EvidenceCapture {
    let source = snapshot_source(target, "native-columns", SnapshotDataset::Columns, 1);
    let definition = NativeCatalogDefinition {
        identity: NativeIdentity::new("orders-column"),
        object_type: "column".into(),
        properties: [
            ("ordinal".into(), "1".into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "orders".into()),
            ("column_name".into(), column.into()),
            ("data_type".into(), "integer".into()),
        ]
        .into(),
        definition: None,
        predicate: None,
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(source.source.clone(), ObjectDefinitionFact::NativeCatalog(Box::new(definition)))
            .unwrap(),
    );
    capture_selected(source, vec![row], sequence, "2020-01-01T11:00:00Z", &[EvidenceFamily::ObjectDefinitions]).await
}

async fn foreign_column_catalog() -> EvidenceCapture {
    use crate::facts::{EngineFact, MssqlFact};
    let mut target =
        crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "orders", "orders.example.test", 1433, None);
    target.incarnation = Some("orders-owner".into());
    let source = snapshot_source(target.into(), "native-columns", SnapshotDataset::Columns, 1);
    let definition = MssqlColumnDefinition {
        table: MssqlObjectIdentity {
            database_id: 7,
            object_id: 25,
            created_without_offset: "2020-01-01T10:00:00.003".into(),
        },
        schema: "dbo".into(),
        table_name: "orders".into(),
        column_id: 1,
        name: "foreign_only".into(),
        table_modified_without_offset: "2020-01-01T10:00:00.003".into(),
        user_type_id: 56,
        system_type_id: 56,
        type_schema: "sys".into(),
        type_name: "int".into(),
        max_length: 4,
        precision: 10,
        scale: 0,
        nullable: false,
        identity: false,
        computed: None,
        default: None,
        collation: None,
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            source.source.clone(),
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlColumn(Box::new(definition)))),
        )
        .unwrap(),
    );
    capture_selected(source, vec![row], 411, "2020-01-01T11:00:00Z", &[EvidenceFamily::ObjectDefinitions]).await
}

#[tokio::test]
async fn catalog_context_is_bound_to_its_primary_receipt_before_roster_lookup() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let families = [
        EvidenceFamily::QueryDefinitions,
        EvidenceFamily::PlanDefinitions,
        EvidenceFamily::QueryRuntime,
        EvidenceFamily::QueryWaits,
    ];
    let columns = column_catalog(source.target.clone(), "observed_column", 433).await;
    let first = capture_selected(source.clone(), rows.clone(), 434, "2020-01-01T12:00:00Z", &families).await;
    let later = capture_selected(source, rows, 435, "2020-01-01T13:00:00Z", &families).await;
    let columns = columns.verified_original().unwrap();
    let first = first.verified_original().unwrap();
    let other = later.verified_original().unwrap();
    assert_eq!(first.source().target, other.source().target);
    assert_ne!(first.original(), other.original());
    let context = catalogs::CatalogContext::from_originals(&first, &[&columns]).unwrap();
    assert_eq!(context.inputs(), [0]);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap(),
    ] {
        let error =
            analyze_original_with_catalogs_in(&other, later.range_id(), &pipeline, &context, &roster).unwrap_err();
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn scoped_query_and_operational_replay_require_the_catalogs_exact_target() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let target = source.target.clone();
    let foreign = foreign_column_catalog().await;
    let same = column_catalog(target.clone(), "observed_column", 412).await;
    let foreign = foreign.verified_original().unwrap();
    let same = same.verified_original().unwrap();
    let foreign = catalogs::CatalogContext::from_catalog_primary(&foreign, &[&foreign]).unwrap();
    assert_eq!(foreign.projected_datasets(), [SnapshotDataset::Columns]);
    let standalone = catalogs::CatalogContext::from_catalog_primary(&same, &[&same]).unwrap();
    let mut other_target = target.clone();
    let CollectionTarget::Database(database) = &mut other_target else { panic!("expected database target") };
    database.incarnation = Some("different-generation".into());
    let other_target = column_catalog(other_target, "different_generation", 418).await;
    let other_target = other_target.verified_original().unwrap();
    let other_target = catalogs::CatalogContext::from_catalog_primary(&other_target, &[&other_target]).unwrap();

    let primary = capture_selected(
        source,
        rows,
        413,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let original = primary.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let owner = roster.require(&crate::engine_ids::POSTGRES).unwrap();
    let scope = RetainedAccess::resolve(&roster, owner.id()).unwrap();
    let query_catalogs = catalogs::CatalogContext::from_originals_with(&original, &[&same], scope).unwrap();
    let mut observed = false;
    analyze_original_for_findings(&original, primary.range_id(), &pipeline, &query_catalogs, &roster, &mut |report| {
        assert!(
            report.snapshot.columns.iter().any(|column| column.table == "orders" && column.name == "observed_column")
        );
        observed = true;
        Ok(())
    })
    .unwrap();
    assert!(observed);
    for roster in [&roster, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap()] {
        let result = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &standalone, roster);
        assert!(
            matches!(result, Err(error) if error.detail == Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
        );
    }
    let mut foreign_was_projected = false;
    let refused =
        analyze_original_for_findings(&original, primary.range_id(), &pipeline, &foreign, &roster, &mut |report| {
            foreign_was_projected |= report.snapshot.columns.iter().any(|column| column.name == "foreign_only");
            Ok(())
        });
    assert!(
        matches!(refused, Err(ref error) if error.detail == Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
    );
    assert!(!foreign_was_projected);
    let refused = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &other_target, &roster);
    assert!(matches!(refused, Err(ref error) if error.detail ==
        Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity))));

    let (counter_source, counter_rows) = test_support::statement_work_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == crate::engine_ids::POSTGRES)
        .unwrap();
    let counters = capture_selected(
        counter_source,
        counter_rows,
        417,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let counters = counters.verified_original().unwrap();
    let output = statement_counters::analyze_statement_counters_in(
        &counters,
        &[&counters],
        &pipeline,
        &catalogs::CatalogContext::default(),
        &roster,
    )
    .unwrap();
    assert!(matches!(output, statement_counters::StatementCounterOutcome::CounterOnly { .. }));
    let Err(error) =
        statement_counters::analyze_statement_counters_in(&counters, &[&counters], &pipeline, &foreign, &roster)
    else {
        panic!("counter-only replay accepted a foreign catalog");
    };
    assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));

    let operation = capture_selected(
        snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0),
        vec![],
        414,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let operation = operation.verified_original().unwrap();
    let operation_catalogs = catalogs::CatalogContext::from_originals_with(&operation, &[&same], scope).unwrap();
    let admitted = analyze_operational_original_in(&operation, &operation_catalogs, &pipeline, &roster, owner).unwrap();
    assert!(admitted.report.snapshot.columns.iter().any(|column| column.name == "observed_column"));
    let other = culprit_portable_roster::builtin_roster().require(&crate::engine_ids::SQLITE).unwrap();
    for (catalog, owner) in [(&operation_catalogs, other), (&foreign, owner), (&query_catalogs, owner)] {
        let Err(error) = analyze_operational_original_in(&operation, catalog, &pipeline, &roster, owner) else {
            panic!("foreign catalog or handle reached retained operational projection");
        };
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn empty_excluded_cached_plan_capture_does_not_return_an_empty_typed_report() {
    let (mut source, _) = test_support::object_definition_retained_input_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::observed(source.source.clone(), 0, true)];
    let empty =
        capture_selected(source, vec![], 415, "2020-01-01T12:00:00Z", &[EvidenceFamily::ObjectDefinitions]).await;
    use crate::retained_synthesis::collected_resources::cached_plans_in;
    let admitted =
        cached_plans_in(&empty, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap())
            .unwrap();
    assert!(admitted.report.entries.is_empty());
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    assert_owner_refusal(cached_plans_in(&empty, &excluded).unwrap_err(), &excluded, crate::engine_ids::MSSQL);
}

#[tokio::test]
async fn standalone_incident_qualifies_execution_profile_even_without_a_report_or_first_basis() {
    use crate::retained_synthesis::checks_synthesis::explanations::{IncidentExplanations, original_observation_in};
    let fixture = test_support::current_execution_profile_fixture(test_support::ExecutionProfileCase::Observed);
    let profile = capture_selected_with_budget(
        fixture.source,
        vec![fixture.row.record],
        416,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    )
    .await;
    let original = profile.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let answer = CurrentExecutionProfileAnswer::from_originals(
        &fixture.focus,
        &fixture.basis_source,
        &fixture.basis,
        original.source(),
        original.original(),
        &[(&reference, original.records()[0].row())],
    )
    .unwrap();
    let focus = fixture.focus;
    let mut episode = fixture
        .episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(Box::new(answer)))),
            },
        )
        .unwrap();
    episode.report = None;
    let originals: [&dyn OriginalProjection<NativeProjection>; 1] = [&original];
    let explanations = IncidentExplanations::new(&originals);
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    assert!(explanations.for_episode_in(&episode, &roster).unwrap().mechanism.is_some());
    let excluding = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let Err(error) = explanations.for_episode_in(&episode, &excluding) else {
        panic!("excluded execution profile was interpreted");
    };
    assert_owner_refusal(error, &excluding, crate::engine_ids::MSSQL);

    let Err(error) = original_observation_in(&original, original.records().len(), &excluding) else {
        panic!("invalid row position was accepted");
    };
    assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[derive(Default)]
struct CheckScopeProbe(std::sync::Mutex<Vec<Vec<EngineId>>>);

impl crate::Check for CheckScopeProbe {
    fn info_in(&self, engines: crate::CheckEngines<'_>) -> crate::CheckInfo {
        self.0.lock().unwrap().push(engines.roster().engines().map(|owner| owner.id()).collect());
        crate::CheckInfo {
            id: crate::CheckId::parse("archive-check-scope").expect("declared check ID"),
            title: "Archive check scope".into(),
            category: crate::Category::Queries,
            engines: engines.where_supported(|_| true),
            requires: vec![crate::Capability::GenericPlans],
            description: "Records the scope of archive check metadata".into(),
        }
    }

    fn run_in(&self, _: &Snapshot, _: crate::EngineAccess, _: crate::CheckPlans<'_>) -> Vec<crate::Finding> {
        vec![]
    }
}

#[tokio::test]
async fn retained_snapshot_uses_only_the_supplied_check_catalog() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let capture = capture_selected(
        source,
        rows,
        419,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let check = Arc::new(CheckScopeProbe::default());
    let pipeline = culprit_core::analysis::Pipeline::builtin()
        .with_check_in(check.clone(), crate::CheckEngines::Admitted(&culprit_portable_roster::builtin_roster()));
    let catalogs = catalogs::CatalogContext::default();
    let inspect_missing = |reports: &mut Vec<Vec<u8>>, report: &crate::Report| {
        reports.push(serde_json::to_vec(&report.snapshot.server.missing).unwrap());
        Ok(())
    };

    let full_roster = culprit_portable_roster::builtin_roster();
    let expected_owners = full_roster.engines().map(|engine| engine.id()).collect::<Vec<_>>();
    check.0.lock().unwrap().clear();
    let mut full = vec![];
    analyze_original_for_findings(
        &original,
        capture.range_id(),
        &pipeline,
        &catalogs,
        &full_roster,
        &mut |report| {
            let assessment = report.assessments.iter().find(|assessment| {
                assessment.check == "archive-check-scope"
            }).expect("the extension must be assessed");
            assert_eq!(
                serde_json::to_string(assessment).unwrap(),
                r#"{"check":"archive-check-scope","title":"Archive check scope","status":"unavailable","reason":"This query capture does not include the evidence needed for this assessment."}"#,
            );
            inspect_missing(&mut full, report)
        },
    )
    .unwrap();
    assert_eq!(full.len(), 1);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope == &expected_owners), "{calls:?}");

    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let mut scoped_missing = vec![];
    check.0.lock().unwrap().clear();
    analyze_original_for_findings(&original, capture.range_id(), &pipeline, &catalogs, &roster, &mut |report| {
        inspect_missing(&mut scoped_missing, report)
    })
    .unwrap();
    assert_eq!(scoped_missing, full);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope.as_slice() == [crate::engine_ids::POSTGRES]), "{calls:?}");
}

struct HeaderOnlyOriginal<'a>(&'a dyn OriginalProjection<NativeProjection>, Option<&'a CollectionDescription>);

impl OriginalProjection<NativeProjection> for HeaderOnlyOriginal<'_> {
    fn source(&self) -> &CollectionDescription {
        self.1.unwrap_or_else(|| self.0.source())
    }

    fn original(&self) -> &DiagnosticCaptureRef {
        self.0.original()
    }

    fn records(&self) -> &[crate::evidence::OriginalProjectionRecord<'_>] {
        panic!("catalog projection read an unrelated activity body");
    }

    fn reference_coverage(&self) -> &ReferenceCoverage {
        self.0.reference_coverage()
    }

    fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.0.captured_rows(stream)
    }

    fn selected_streams(&self) -> Box<dyn Iterator<Item = TelemetryStream> + '_> {
        self.0.selected_streams()
    }

    fn collected_from(&self) -> &str {
        self.0.collected_from()
    }

    fn collected_until(&self) -> &str {
        self.0.collected_until()
    }

    fn gaps(&self) -> &[EvidenceGap] {
        self.0.gaps()
    }
}

#[tokio::test]
async fn standalone_catalog_checks_the_dataset_and_ignores_non_catalog_context_before_admission() {
    let (activity, rows) = test_support::activity_evidence_cases().remove(0);
    assert_eq!(activity.target.engine(), crate::engine_ids::MSSQL);
    let activity =
        capture_selected(activity, rows, 420, "2020-01-01T09:00:00Z", &[EvidenceFamily::ActivityObservations]).await;
    let activity = activity.verified_original().unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let Err(saved) = catalogs::CatalogContext::from_catalog_primary(&activity, &[&activity]) else {
        panic!("activity is not a catalog");
    };
    let Err(scoped) = catalogs::CatalogContext::from_catalog_primary_in(&activity, &[&activity], &excluded) else {
        panic!("activity is not a catalog");
    };
    assert_eq!(serde_json::to_vec(&scoped).unwrap(), serde_json::to_vec(&saved).unwrap());

    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let columns = column_catalog(pg.into(), "name", 421).await;
    let columns = columns.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let context = catalogs::CatalogContext::from_catalog_primary_in(
        &columns,
        &[&columns, &HeaderOnlyOriginal(&activity, None)],
        &roster,
    )
    .unwrap();
    assert_eq!(context.inputs(), [0]);
    assert_eq!(context.projected_datasets(), [SnapshotDataset::Columns]);
}

#[tokio::test]
async fn scoped_catalog_admits_and_qualifies_its_authenticated_native_rows() {
    let (source, rows) = test_support::mssql_schema_catalog_evidence(test_support::MssqlSchemaCatalogCase::Exact)
        .into_iter()
        .find(|(source, _)| source.observation.snapshot().unwrap().dataset == SnapshotDataset::CheckConstraints)
        .unwrap();
    let mut pg = source.clone();
    pg.target =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None)
            .into();
    pg.partition = SourcePartition::Target;
    let foreign = capture_selected_for_foreign_owner_refusal(
        pg,
        rows.clone(),
        431,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let mut wrong_dataset = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong_dataset.observation else { panic!("catalog") };
    snapshot.dataset = SnapshotDataset::Triggers;
    let wrong_dataset = capture_selected(
        wrong_dataset,
        rows.clone(),
        433,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let matching =
        capture_selected(source, rows, 432, "2020-01-01T11:00:00Z", &[EvidenceFamily::ObjectDefinitions]).await;
    let foreign = foreign.verified_original().unwrap();
    let matching = matching.verified_original().unwrap();
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &narrow) else {
        panic!("the header cannot admit a foreign constraint row");
    };
    let restricted_error = serde_json::to_value(error).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &full) else {
        panic!("an admitted engine's constraint still cannot belong to another engine's original");
    };
    assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [&full, &narrow] {
        let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
        let error = analyze_catalog_originals_in(&foreign, &[&foreign], &pipeline, roster, owner)
            .err()
            .expect("catalog analysis must validate the original before running checks");
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let wrong_dataset = wrong_dataset.verified_original().unwrap();
    for roster in [&full, &narrow] {
        let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&wrong_dataset, &[&wrong_dataset], roster)
        else {
            panic!("a constraint row cannot qualify a trigger catalog");
        };
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &narrow) else {
        panic!("the valid SQL Server catalog must still be admitted");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);
    let context = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &full).unwrap();
    assert_eq!(context.projected_datasets(), [SnapshotDataset::CheckConstraints]);
}

#[tokio::test]
async fn standalone_catalog_rejects_a_mismatched_primary_slot_before_admission() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.clone().into(), "name", 437).await;
    let substituted = column_catalog(pg.into(), "name", 438).await;
    let primary = primary.verified_original().unwrap();
    let substituted = substituted.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
    let expected = serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap();
    for roster in [&full, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap()] {
        let error = catalogs::CatalogContext::from_catalog_primary_in(&primary, &[&substituted], roster).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
        let error = analyze_catalog_originals_in(&primary, &[&substituted], &pipeline, roster, owner).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }
}

#[tokio::test]
async fn standalone_catalog_requires_companion_ownership_before_reporting_qualification() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.into(), "name", 430).await;
    let companion = foreign_column_catalog().await;
    let primary = primary.verified_original().unwrap();
    let companion = companion.verified_original().unwrap();
    let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&primary, &companion];
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();

    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &narrow) else {
        panic!("the excluded companion affected qualification");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);
    let Err(error) = analyze_catalog_originals_in(&primary, &originals, &pipeline, &narrow, owner) else {
        panic!("the excluded companion affected the catalog report");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);

    let context = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &full).unwrap();
    let analysis = analyze_catalog_originals_in(&primary, &originals, &pipeline, &full, owner).unwrap();
    assert_eq!(context.issues(), [crate::DerivedContextIssue::UnqualifiedCatalogScope]);
    assert_eq!(analysis.issues, context.issues());
    assert_eq!(context.inputs(), [0]);
}

fn replay_with_both_policies(
    primary: &EvidenceCapture,
    context: &[&EvidenceCapture],
) -> (DerivedDiagnosis, DerivedDiagnosis) {
    use crate::retained_synthesis::ChecksSynthesizer;
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let analyzer = ChecksSynthesizer::new(pipeline, "archive-redaction-parity").unwrap();
    let display = DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
    let recorded_at = "2026-11-22T10:01:00Z";
    let legacy = analyzer
        .synthesize_captures_in(primary, context, recorded_at, &display, &culprit_portable_roster::builtin_roster())
        .unwrap();
    let scoped = analyzer
        .synthesize_captures_in(primary, context, recorded_at, &display, &culprit_portable_roster::builtin_roster())
        .unwrap();
    (legacy, scoped)
}

#[tokio::test]
async fn scoped_incident_redaction_preserves_the_serialized_incident() {
    let (source, rows) = test_support::diagnostic_evidence_cases().remove(0);
    let primary =
        capture_selected(source, rows, 501, "2020-01-01T12:15:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let (legacy, scoped) = replay_with_both_policies(&primary, &[]);
    assert_eq!(legacy.incidents.len(), 1);
    assert_eq!(serde_json::to_vec(&legacy.incidents).unwrap(), serde_json::to_vec(&scoped.incidents).unwrap());
}

#[tokio::test]
async fn scoped_job_redaction_preserves_the_serialized_change() {
    let (source, rows) = test_support::job_execution_evidence(test_support::JobExecutionCase::TimescaleFailed);
    let primary =
        capture_selected(source, rows, 502, "2026-11-22T10:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let (legacy, scoped) = replay_with_both_policies(&primary, &[]);
    assert!(legacy.changes.iter().any(|change| change.change.job_execution.is_some()));
    assert_eq!(serde_json::to_vec(&legacy.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

async fn rep_gauge_capture(minute: u8, queue: u64) -> EvidenceCapture {
    use crate::facts::{EngineFact, MysqlFact};
    let (mut source, mut rows) = test_support::galera_evidence(test_support::GaleraCase::Queued);
    let from = format!("2020-01-01T00:{minute:02}:00Z");
    let until = format!("2020-01-01T00:{minute:02}:01Z");
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mysql(MysqlFact::GaleraScope { metadata })),
        ..
    } = &mut source.observation
    else {
        panic!("expected Galera snapshot")
    };
    metadata.observed_at.clone_from(&from);
    snapshot.observed_from.clone_from(&from);
    snapshot.observed_until.clone_from(&until);
    let [TelemetryRecord::Operational(row)] = rows.as_mut_slice() else { panic!("expected one point") };
    let crate::ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(point))) = &mut row.body else {
        panic!("expected a Galera reading");
    };
    point.observed_from.clone_from(&from);
    point.observed_until = until;
    point.receive_queue = Some(queue.to_string());
    row.key = point.key().unwrap();
    capture_selected(source, rows, 510 + u64::from(minute), &from, &[EvidenceFamily::OperationalSamples]).await
}

#[tokio::test]
async fn scoped_replication_redaction_preserves_the_serialized_change() {
    let earlier = rep_gauge_capture(1, 7).await;
    let later = rep_gauge_capture(4, 107).await;
    let (legacy, scoped) = replay_with_both_policies(&later, &[&earlier]);
    assert_eq!(legacy.changes.len(), 1);
    assert_eq!(legacy.changes[0].change.kind, crate::EventKind::Replication);
    assert_eq!(serde_json::to_vec(&legacy.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

async fn changed_setting(target: CollectionTarget, at: &str, value: &str, sequence: u64) -> EvidenceCapture {
    let mut source = snapshot_source(target, "native-settings", SnapshotDataset::Settings, 1);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.observed_from = at.into();
    snapshot.observed_until = at.into();
    snapshot.sources = vec![StateSourceCoverage::collected(source_id::SETTINGS.into(), 1)];
    let row = TelemetryRecord::Setting(SettingObservation {
        source: source_id::SETTINGS.into(),
        namespace: "sys.database_scoped_configurations".into(),
        name: "MAXDOP".into(),
        scope: crate::MeasurementScope::Database,
        nature: SettingNature::Configuration,
        value: Some(value.into()),
        value_in_use: None,
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    });
    capture_selected(source, vec![row], sequence, at, &[EvidenceFamily::SettingObservations]).await
}

#[tokio::test]
async fn scoped_setting_redaction_preserves_the_serialized_change() {
    let fixture = test_support::query_compilation_followup_original();
    let target = fixture.source.target.clone();
    let primary = capture_selected(
        fixture.source,
        fixture.records,
        520,
        "2020-01-01T12:01:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let before = changed_setting(target.clone(), "2020-01-01T10:00:00Z", "0", 521).await;
    let after = changed_setting(target, "2020-01-01T11:00:00Z", "8", 522).await;
    let (legacy, scoped) = replay_with_both_policies(&primary, &[&before, &after]);
    assert_eq!(legacy.changes.len(), 1);
    assert_eq!(legacy.changes[0].change.object.as_deref(), Some("MAXDOP"));
    assert_eq!(serde_json::to_vec(&legacy.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

#[tokio::test]
async fn an_exact_foreign_activity_receipt_cannot_contribute_to_an_incident() {
    let (source, rows) = test_support::blocking_evidence(test_support::BlockingCase::Matched);
    assert_eq!(source.target.engine(), crate::engine_ids::POSTGRES);
    let activity =
        capture_selected(source, rows, 580, "2020-01-01T12:00:01Z", &[EvidenceFamily::ActivityObservations]).await;
    let original = activity.verified_original().unwrap();
    let TelemetryRecord::Activity(actor) = &original.records()[0].row().record else { panic!() };
    let reference = original.reference(0).unwrap();

    let (mut source, mut rows) = test_support::diagnostic_evidence_cases().remove(0);
    assert_eq!(source.target.engine(), crate::engine_ids::MSSQL);
    let TelemetryRecord::Operational(observation) = &mut rows[0] else { panic!() };
    let crate::ObservationBody::DiagnosticRevision(saved) = &mut observation.body else { panic!() };
    let episode = DiagnosticEpisode::start(
        saved.episode.scope.clone(),
        DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        "2020-01-01T12:00:02Z".into(),
        reference.clone(),
    )
    .unwrap();
    let at = "2020-01-01T12:00:03Z";
    **saved = DiagnosticRevision::between(None, episode, at).unwrap().unwrap();
    let current = saved.episode.clone();
    observation.key.clone_from(&saved.id);
    let TelemetryRecord::DiagnosticCheckpoint(checkpoint) = &mut rows[1] else { panic!() };
    checkpoint.episodes = vec![current];
    checkpoint.input = reference.capture_ref();
    checkpoint.id = checkpoint.expected_id().unwrap();
    let SourceObservation::Diagnostics(header) = &mut source.observation else { panic!() };
    header.parent = reference.capture_ref();
    header.analyzed_at = at.into();

    let primary = capture_selected(source, rows, 581, at, &[EvidenceFamily::OperationalSamples]).await;
    let analyzer = crate::retained_synthesis::ChecksSynthesizer::new(
        std::sync::Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "scope-test",
    )
    .unwrap();
    let display = DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap(),
    ] {
        let error = analyzer.synthesize_captures_in(&primary, &[&activity], at, &display, &roster).unwrap_err();
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn incident_contributors_must_share_the_scope_and_the_rows_typed_owner() {
    let (mut source, rows) = test_support::blocking_evidence(test_support::BlockingCase::Matched);
    // A scheduled Activity read has no focused request binding. A focused export would reject
    // the changed actor before the archive reader had an independently authenticated row to check.
    source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
    let mut scope = DiagnosticScope::from_source(&source).unwrap();
    for (foreign_database, foreign_native) in [(true, false), (false, true), (false, false)] {
        let mut rows = rows.clone();
        for record in &mut rows {
            let TelemetryRecord::Activity(actor) = record else { panic!("activity") };
            let native = if foreign_native {
                actor.key.session.generation = "1".into();
                actor.key.request = Some(NativeActivityIdentity { id: "2".into(), generation: "3".into() });
                SessionNativeContext::Mysql(MysqlSessionContext {
                    default_database: Some("orders".into()),
                    request_schema: None,
                    thread_type: None,
                    thread_name: None,
                })
            } else {
                SessionNativeContext::Postgres(PostgresSessionContext {
                    database_oid: Some("42".into()),
                    database_name: Some("db".into()),
                    backend_type: Some("client backend".into()),
                })
            };
            actor.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(native)),
            }));
            assert!(actor.is_valid());
        }
        let at = "2020-01-01T12:00:01Z";
        let families = &[EvidenceFamily::ActivityObservations];
        let activity = if foreign_native {
            capture_selected_for_foreign_owner_refusal(source.clone(), rows, 583, at, families).await
        } else {
            capture_selected(source.clone(), rows, 583, at, families).await
        };
        let original = activity.verified_original().unwrap();
        let exported = original.records()[0].row();
        let TelemetryRecord::Activity(actor) = &exported.record else { panic!("activity") };
        let reference = if foreign_native {
            assert!(original.reference(0).is_err());
            DiagnosticEvidenceRef {
                capture: exported.capture.clone(),
                manifest_sha256: original.capture_manifest_sha256().into(),
                source_scope_id: original.source().captured_range().unwrap().scope_id.clone(),
                stream: exported.record.stream(),
                native_key: exported.record.native_identity(),
                batch_id: exported.batch_id.clone(),
                record_id: exported.record_id.clone().unwrap(),
                payload_sha256: exported.payload_sha256().unwrap(),
                representation_version: exported.representation_version,
                row_ordinal: 0,
            }
        } else {
            original.reference(0).unwrap()
        };
        scope.target = source.target.clone();
        if foreign_database {
            let CollectionTarget::Database(target) = &mut scope.target else { panic!("database") };
            target.database = "warehouse".into();
        }

        let (mut diagnosis, mut records) = test_support::diagnostic_evidence_cases().remove(0);
        diagnosis.target = scope.target.clone();
        let at = "2020-01-01T12:00:03Z";
        let episode = DiagnosticEpisode::start(
            scope.clone(),
            DiagnosticSignal::Activity {
                key: actor.key.clone(),
                condition: ActivityCondition::LongRunning,
                policy: ActivityPolicy::default(),
            },
            "2020-01-01T12:00:02Z".into(),
            reference.clone(),
        )
        .unwrap();
        let revision = DiagnosticRevision::between(None, episode, at).unwrap().unwrap();
        let [TelemetryRecord::Operational(record), TelemetryRecord::DiagnosticCheckpoint(checkpoint)] =
            records.as_mut_slice()
        else {
            panic!("diagnostic records")
        };
        checkpoint.target = diagnosis.target.clone();
        checkpoint.episodes = vec![revision.episode.clone()];
        checkpoint.input = reference.capture_ref();
        checkpoint.id = checkpoint.expected_id().unwrap();
        record.key.clone_from(&revision.id);
        record.body = crate::ObservationBody::DiagnosticRevision(Box::new(revision));
        let SourceObservation::Diagnostics(header) = &mut diagnosis.observation else { panic!("diagnostics") };
        header.parent = reference.capture_ref();
        header.analyzed_at = at.into();
        header.scope_bindings = [(scope.key().unwrap(), scope.clone())].into();
        let primary = capture_selected(diagnosis, records, 584, at, &[EvidenceFamily::OperationalSamples]).await;
        let analyzer = crate::retained_synthesis::ChecksSynthesizer::new(
            Arc::new(culprit_core::analysis::Pipeline::builtin()),
            "scope-test",
        )
        .unwrap();
        let display =
            DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap(),
        ] {
            let reply = analyzer.synthesize_captures_in(&primary, &[&activity], at, &display, &roster);
            if foreign_database || foreign_native {
                assert_eq!(
                    serde_json::to_value(reply.unwrap_err()).unwrap(),
                    serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap(),
                );
            } else {
                let result = reply.unwrap();
                let query = &result.incidents[0].affected_queries[0];
                let caller = query.caller.as_ref().unwrap().session_context.as_ref().unwrap();
                assert!(matches!(caller.native.as_deref(), Some(SessionNativeContext::Postgres(_))));
            }
        }
    }
}

#[tokio::test]
async fn registered_operational_meaning_is_exact_and_runs_after_owner_and_catalog_admission() {
    use crate::retained_synthesis::collected_evidence::native_operations::{
        MeaningKey, NativeMeaning, OperationalProjection,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Projection(Arc<AtomicUsize>);
    impl OperationalProjection for Projection {
        fn populate(&self, _: &CapturedOperationalRead, _: &mut Snapshot, _: &crate::Roster) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn includes(&self, _: &TelemetryRecord, _: &crate::Finding) -> bool {
            false
        }
        fn representative(
            &self,
            _: &dyn OriginalProjection<NativeProjection>,
            _: &crate::Finding,
        ) -> Result<Option<crate::DerivedQuery>> {
            Ok(None)
        }
    }

    let full = culprit_portable_roster::builtin_roster();
    let engine = crate::engine_ids::POSTGRES;
    let owner = full.require(&engine).unwrap();
    let target = CollectionTarget::Database(crate::DatabaseIdentity::server(
        engine.clone(),
        "orders",
        "fixture.invalid",
        5432,
        None,
    ));
    let source = snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0);
    let at = "2020-01-01T12:00:00Z";
    let capture = capture_selected(source, vec![], 500, at, &[EvidenceFamily::OperationalSamples]).await;
    let original = capture.verified_original().unwrap();
    let key = MeaningKey {
        owner: engine,
        stream: culprit_protocol::TelemetryStream::OperationalSamples,
        dataset: SnapshotDataset::Operational.qualified_name().unwrap(),
        source: culprit_model::SourceId::parse("native-operation").unwrap(),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let projection = Arc::new(Projection(calls.clone()));
    let mut registry = NativeMeaning::default();
    registry.register(key.clone(), projection.clone()).unwrap();
    assert_eq!(
        registry.register(key, projection).unwrap_err().detail,
        Some(crate::ErrorDetail::Delivery(DeliveryProblem::Conflict)),
    );
    let mut unrelated = original.source().clone();
    unrelated.source = "different-source".into();
    assert!(registry.for_original(&unrelated).unwrap().is_none());

    let projection = registry.for_original(original.source()).unwrap();
    assert!(projection.is_some());
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    assert!(
        operational::analyze_operational_original_registered(
            &original,
            &catalogs::CatalogContext::default(),
            &pipeline,
            &excluded,
            owner,
            projection,
        )
        .is_err()
    );
    let different =
        snapshot_source(original.source().target.clone(), "different-source", SnapshotDataset::Operational, 0);
    let unrelated = capture_selected(different, vec![], 501, at, &[EvidenceFamily::OperationalSamples]).await;
    let unrelated = unrelated.verified_original().unwrap();
    let access = RetainedAccess::resolve(&full, owner.id()).unwrap();
    let other_catalog = catalogs::CatalogContext::from_originals_with(&unrelated, &[&unrelated], access).unwrap();
    assert!(
        operational::analyze_operational_original_registered(
            &original,
            &other_catalog,
            &pipeline,
            &full,
            owner,
            projection,
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let report = operational::analyze_operational_original_registered(
        &original,
        &catalogs::CatalogContext::default(),
        &pipeline,
        &full,
        owner,
        projection,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(report.report.snapshot.server.engine, owner.id());
    assert!(report.report.snapshot.workload.is_none());
}
