use super::{
    AnalysisOrigin, AnalysisPolicy, DeliveryProblem, Result, RetainedAccess, Roster, analyze_catalog_originals_in,
    analyze_in, analyze_operational_original_in, analyze_original_for_findings, analyze_original_with_catalogs_in,
    captures_of, catalogs, settings, snapshot, statement_counters,
};
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::telemetry::*;
use crate::{SnapshotDraft as Snapshot, source_id};
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::original_projection::catalog::{places, qualify};
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_evidence::original_projection::state::complete_catalog;
use culprit_model::EngineId;
use culprit_model::{
    catalog::NativeCatalogDefinition,
    coverage::{SourceState, StateSourceCoverage},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::NativeCounterSet,
    plan::digest,
    time::SourceContinuity,
    workload::{
        family::{RecordedInterval, StatementId},
        share::{OmittedStatements, RankedStatements, RecognizedStatements},
    },
};
use culprit_mssql::suspect_pages;
use culprit_mssql::{
    backup_history::SOURCE as MSSQL_BACKUP_HISTORY_SOURCE,
    catalog::{columns::MssqlColumnDefinition, database_properties::DATABASE_PROPERTIES_SOURCE},
    resources::instance::INSTANCE_RESOURCES_SOURCE,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mysql_knowledge::settings::MysqlSettingsFormat;
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsFormat;
use culprit_protocol::EvidenceGap;
use culprit_protocol::{CollectionTarget, NativeReadContext, RestOfPopulation, SourcePartition, TelemetryStream};
use std::sync::Arc;

use crate::test_support::captures::{self, ReadOnlyFixture};
use crate::test_support::{DATABASE_PROPERTIES, instance_resources, own_report, performance_counters};

#[tokio::test]
async fn registering_native_ids_does_not_add_unavailable_sources_to_unrelated_archives() {
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let mssql_roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let postgres_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let full_roster = culprit_portable_roster::builtin_roster();
    let (source, rows) = captures::backup_history();
    let mssql = ReadOnlyFixture::capture_selected(
        source,
        rows,
        1,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let backup = analyze_operational_original_in(
        &mssql.verified_original().unwrap(),
        &catalogs::CatalogContext::default(),
        &pipeline,
        &mssql_roster,
        mssql_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let (source, rows) = captures::settings();
    let postgres = ReadOnlyFixture::capture_selected(
        source,
        rows,
        2,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let original = postgres.verified_original().unwrap();
    let settings = settings::analyze_settings_original_in(&original, &pipeline, &postgres_roster).unwrap();
    let settings_full = settings::analyze_settings_original_in(&original, &pipeline, &full_roster).unwrap();

    let backup_posture = [(culprit_model::posture::POSTURE_SOURCE, SourceState::Collected)];
    for (report, roster, engine, native, state, expected_extra) in [
        (
            backup.report,
            &mssql_roster,
            culprit_portable_roster::engine_ids::MSSQL,
            MSSQL_BACKUP_HISTORY_SOURCE,
            SourceState::Partial,
            backup_posture.as_slice(),
        ),
        (
            settings.report,
            &postgres_roster,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_model::coverage::sources::SETTINGS,
            SourceState::Collected,
            &[],
        ),
        (
            settings_full.report,
            &full_roster,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_model::coverage::sources::SETTINGS,
            SourceState::Collected,
            &[],
        ),
    ] {
        crate::ResolvedReport::resolve(&report, roster).unwrap();
        let snapshot = &report.snapshot;
        assert_eq!(snapshot.server.engine, engine);
        assert_eq!(snapshot.source_outcome(native).unwrap().state, state);
        let owns_sections = engine == culprit_portable_roster::engine_ids::MSSQL;
        for id in [
            DATABASE_PROPERTIES_SOURCE,
            INSTANCE_RESOURCES_SOURCE,
            culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
            culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
            culprit_mssql::suspect_pages::SOURCE,
        ] {
            let expected = owns_sections.then_some(SourceState::Unavailable);
            assert_eq!(snapshot.source_outcome(id).map(|row| row.state), expected, "{id}");
        }
        let declared = crate::own_policies(&roster.require(&engine).unwrap().id()).sources.archive;
        let expected: Vec<_> = declared.iter().copied().chain(expected_extra.iter().map(|(id, _)| *id)).collect();
        let actual: Vec<_> = snapshot.sources.iter().map(|outcome| outcome.source.as_str()).collect();
        assert_eq!(actual, expected, "{engine:?} archive sources");
        for (id, state) in expected_extra {
            assert_eq!(snapshot.source_outcome(id).unwrap().state, *state);
        }
        let sections = &report.sections;
        assert_eq!(own_report(sections, DATABASE_PROPERTIES).is_some(), owns_sections);
        assert_eq!(sections.section("memory_clerks").is_some(), owns_sections);
        assert_eq!(instance_resources(sections).is_some(), owns_sections);
        assert_eq!(!performance_counters(sections).is_empty(), owns_sections);
        assert_eq!(sections.section(culprit_mssql::suspect_pages::SOURCE).is_some(), owns_sections);
    }
}

#[tokio::test]
async fn sql_server_suspect_pages_archive_keeps_selected_evidence_distinct_from_scan_coverage() {
    let (source, rows) = captures::suspect_denied();
    assert!(rows.is_empty());
    let archive = ReadOnlyFixture::capture_selected(
        source.clone(),
        rows.clone(),
        411,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    assert!(archive.is_read_complete(), "{:?}", archive.gaps());
    assert_eq!(archive.source(), &source);
    assert!(archive.records().is_empty());
    let context = suspect_pages::recorded_context(archive.source()).unwrap();
    assert_eq!(context.target, source.target);
    assert_eq!(context.partition, source.partition);
    let native = source.observation.snapshot().unwrap();
    assert_eq!(context.observed_from, native.observed_from);
    assert_eq!(context.observed_until, native.observed_until);
    assert_eq!(context.database_writable, Some(true));
    assert!(matches!(&source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    let original = archive.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: "orders-retained-suspect-pages",
        pipeline: &pipeline,
        origin: AnalysisOrigin::RetainedInput,
        catalogs: &catalogs,
        earlier: None,
    };
    let database = original.source().target.database().unwrap();
    let engine = RetainedAccess::bind(&roster, owner, database.engine.clone()).unwrap();
    let snapshot = snapshot(&original, &original.source().target, None, None, &policy, engine).unwrap();
    assert!(snapshot.mssql_suspect_pages().is_none());
    let report = pipeline.run_admitted(snapshot, &roster, owner).unwrap();
    culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
    let section = report.section(culprit_mssql::suspect_pages::SOURCE).unwrap();
    assert_eq!(section.header.provenance.scan_id.as_deref(), Some(report.snapshot.id.as_str()));
    assert_eq!(section.header.status, culprit_model::SectionStatus::Unavailable);
    assert!(section.body.values.is_empty());
    assert!(section.header.observed_rows.is_none());
}

#[test]
fn suspect_page_history_is_a_selected_report_for_every_coverage_state() {
    let (mut source, _) = captures::suspect_denied();
    let id = culprit_mssql::suspect_pages::SOURCE;
    for coverage in [
        StateSourceCoverage::observed(id.into(), 1, true),
        StateSourceCoverage::observed(id.into(), 1, false),
        StateSourceCoverage::unavailable(id.into(), culprit_model::error::ErrorCode::PermissionDenied, None),
        StateSourceCoverage::unavailable(id.into(), culprit_model::error::ErrorCode::Unsupported, None),
    ] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else {
            panic!("expected suspect page history");
        };
        snapshot.records = coverage.records;
        snapshot.sources = vec![coverage];
        assert!(crate::telemetry::publication::observation(&source).is_ok());
    }
}

struct NeverPrepare;
impl culprit_core::analysis::Prepare for NeverPrepare {
    fn name(&self) -> &str {
        "refused-original"
    }

    fn prepare_in_roster(
        &self,
        _: &mut Snapshot,
        _: crate::analysis::PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        panic!("an excluded original reached the analysis pipeline");
    }
}

fn assert_owner_refusal(error: culprit_model::error::Error, roster: &Roster, engine: EngineId) {
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

async fn orders_history_capture() -> EvidenceCapture {
    let (source, rows) = captures::orders_history();
    ReadOnlyFixture::capture_selected(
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
    .await
}

#[tokio::test]
async fn history_qualifies_one_page_reader_before_any_population_is_prepared() {
    let capture = orders_history_capture().await;
    let original = capture.verified_original().unwrap();
    let history = super::HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&capture.source().target.engine()).unwrap();
    let foreign = roster.engines().find(|engine| *engine != owner).unwrap();
    let (_, _, lookups, _) = culprit_model::lookup_observer::observe_policy(|| {
        assert!(history.prepare(foreign, |_| panic!("foreign owner reached the parser"), |_| None).is_err());
    });
    assert_eq!(lookups, 0);
    let (prepared, _, lookups, _) = culprit_model::lookup_observer::observe_policy(|| {
        history.prepare(owner, |_| Ok(None), |_| None).unwrap().collect::<Result<Vec<_>>>().unwrap()
    });
    assert!(!prepared.is_empty());
    assert_eq!(lookups, 1);
}

#[tokio::test]
async fn a_closed_hour_carries_the_totals_that_a_share_of_its_waits_needs() {
    let roster = culprit_portable_roster::builtin_roster();
    let totals = async |source, rows, families: &[EvidenceFamily]| {
        let capture = ReadOnlyFixture::capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", families).await;
        let original = capture.verified_original().unwrap();
        let history = super::HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
        let owner = roster.require(&capture.source().target.engine()).unwrap();
        let [prepared] =
            &history.prepare(owner, |_| Ok(None), |_| None).unwrap().collect::<Result<Vec<_>>>().unwrap()[..]
        else {
            panic!("one population")
        };
        prepared.workload.as_ref().unwrap().recorded_totals.clone().unwrap()
    };
    let runtime = [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions, EvidenceFamily::QueryRuntime];
    let (source, mut rows) = captures::orders_history();
    for row in &mut rows {
        if let TelemetryRecord::QueryRuntime(row) = row {
            use culprit_model::runtime_measurement::{RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit};
            row.metrics.push(RuntimeMetric::average(RuntimeMetricKey::Rows, RuntimeMetricUnit::Count, 2.0));
        }
    }
    let with_waits = [&runtime[..], &[EvidenceFamily::QueryWaits]].concat();
    let whole = totals(source.clone(), rows.clone(), &with_waits).await;
    // One statement ran 50 times under two plans, and both waited for locks.
    assert_eq!((whole.rows, whole.logical_reads), (Some(100.0), None));
    let lock = [(culprit_model::WaitClass::Lock, 30.0)].into();
    assert_eq!(whole.waits, Some(culprit_model::workload::RecordedWaits { known_ms: lock, unassigned_ms: 0.0 }));

    // Without the waits of the hour, the other totals stay.
    let unread = totals(source, rows, &runtime).await;
    assert_eq!(unread, culprit_model::workload::RecordedTotals { waits: None, ..whole });
}

#[tokio::test]
async fn a_closed_hour_hands_every_query_with_its_plans_and_waits_to_the_ranking() {
    let capture = orders_history_capture().await;
    let original = capture.verified_original().unwrap();
    let history = super::HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&capture.source().target.engine()).unwrap();
    let ranked = |answer: Option<(RankedStatements, StatementId)>| {
        let seen = std::cell::RefCell::new(Vec::new());
        let rank = |interval: RecordedInterval<'_>| {
            let [query] = &interval.queries[..] else { panic!("one query") };
            assert!(interval.undescribed.is_empty());
            assert_eq!(query.work, interval.whole.work);
            let plans: Vec<_> = query.plans.iter().map(|plan| plan.plan_id.clone()).collect();
            seen.borrow_mut().push((query.query.query_id.clone(), plans, query.work.clone()));
            answer.clone().map(|(ranked, id)| RecognizedStatements { ranked, ids: vec![Some(id)], without_text: None })
        };
        let [prepared] = &history.prepare(owner, |_| Ok(None), rank).unwrap().collect::<Result<Vec<_>>>().unwrap()[..]
        else {
            panic!("one population")
        };
        let workload = prepared.workload.as_ref().unwrap();
        let [query] = &workload.queries[..] else { panic!("one query") };
        (seen.take(), workload.contributors.clone(), query.statement.clone())
    };
    let (seen, unranked, unnamed) = ranked(None);
    let [(query, plans, work)] = &seen[..] else { panic!("asked once") };
    assert_eq!((query.as_str(), work.calls), ("17", 50.0));
    assert_eq!(plans, &["47", "8"]);
    assert_eq!(work.totals.waits.as_ref().unwrap().known_ms, [(culprit_model::WaitClass::Lock, 30.0)].into());
    assert_eq!((unranked, unnamed), (None, None));

    let answer = RankedStatements {
        whole: vec![],
        statements: vec![],
        omitted: None,
        compared: vec![],
        call_patterns: vec![],
        followed: vec![],
        contended: None,
        growing: None,
    };
    let id = StatementId::HashOnly { hash: "F1".into(), schema: None };
    let (_, contributors, statement) = ranked(Some((answer.clone(), id.clone())));
    assert_eq!((contributors, statement), (Some(answer), Some(id)));
}

/// Only such an hour proves that the incident of a statement is over.
#[tokio::test]
async fn a_closed_hour_in_which_nothing_ran_is_ranked_too() {
    let (source, mut rows) = captures::orders_history();
    rows.retain(|row| !matches!(row, TelemetryRecord::QueryRuntime(_) | TelemetryRecord::QueryWaits(_)));
    let families = [
        EvidenceFamily::QueryDefinitions,
        EvidenceFamily::PlanDefinitions,
        EvidenceFamily::QueryRuntime,
        EvidenceFamily::QueryWaits,
    ];
    let capture = ReadOnlyFixture::capture_selected(source, rows, 301, "2020-01-01T12:00:00Z", &families).await;
    let original = capture.verified_original().unwrap();
    let history = super::HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
    let owner = culprit_portable_roster::builtin_roster().require(&capture.source().target.engine()).unwrap();
    let rank = |hour: RecordedInterval<'_>| {
        assert!(hour.queries.is_empty() && hour.undescribed.is_empty());
        let mut ranked = RankedStatements::without_work(hour.whole.interval.clone());
        ranked.whole = vec![hour.whole];
        Some(RecognizedStatements { ranked, ids: vec![], without_text: None })
    };
    let [quiet] = &history.prepare(owner, |_| Ok(None), rank).unwrap().collect::<Result<Vec<_>>>().unwrap()[..] else {
        panic!("one population")
    };
    assert!(quiet.workload.is_none());
    let [whole] = &quiet.ranked.as_ref().unwrap().whole[..] else { panic!("one hour") };
    assert_eq!((whole.work.calls, whole.work.elapsed_ms), (0.0, Some(0.0)));
}

/// Nobody may take a statement that isn't listed for one that didn't run.
#[tokio::test]
async fn the_page_of_an_hour_with_a_rest_says_how_much_a_statement_without_a_measurement_can_have_done() {
    use culprit_checks::ledger;
    use culprit_model::{
        cause::CauseSubject,
        derived_diagnosis::CollectedQueryRuntimeTotals,
        ledger::{LedgerKey, LedgerMeasure},
        workload::{family::RecordedWork, share::WorkMeasure},
    };
    let page = async |rest: Option<OmittedStatements>| {
        let (mut source, rows) = captures::orders_history();
        let history = history_of(&mut source);
        let qualifiers = history.population_catalog.iter().flat_map(|catalog| &catalog.populations).next();
        assert!(qualifiers.is_none(), "this history has one population");
        history.unlisted =
            rest.into_iter().map(|statements| RestOfPopulation { qualifiers: [].into(), statements }).collect();
        let families = &WHOLE_HISTORY;
        let capture = ReadOnlyFixture::capture_selected(source, rows, 303, "2020-01-01T12:00:00Z", families).await;
        let original = capture.verified_original().unwrap();
        let history = super::HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = RetainedAccess::resolve(&roster, capture.source().target.engine()).unwrap();
        let pipeline = culprit_core::analysis::Pipeline::builtin();
        let rank = super::ranking(&pipeline, engine);
        let hour = history.prepare(engine.owner(), |_| Ok(None), rank).unwrap().next().unwrap().unwrap();
        let totals = hour.totals.as_ref().unwrap().report();
        let ranked = hour.workload.unwrap().contributors.unwrap();
        let read = ledger::ReadInterval {
            scope: "orders".into(),
            source: "history".into(),
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            recording: culprit_protocol::IntervalRecording::Throughout,
            read_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00Z").unwrap(),
            input: culprit_model::Digest::sha256(b"hour"),
        };
        let page = ledger::page_of(read, &ranked, hour.without_text.as_ref()).unwrap().unwrap();
        (page, totals)
    };
    let elapsed = LedgerMeasure::Work(WorkMeasure::Elapsed);
    let all = LedgerKey { subject: CauseSubject::Database, by: None, measure: elapsed };
    let (whole, listed) = page(None).await;
    assert!(whole.left_out.is_empty());

    let ran = |calls, ms| RecordedWork { calls, elapsed_ms: Some(ms), ..RecordedWork::nothing() };
    let mut rest = OmittedStatements::nothing();
    rest.add(&ran(700.0, 9_000.0), true);
    rest.add(&ran(200.0, 1_000.0), true);
    let (cut, totals) = page(Some(rest)).await;
    let left = &cut.left_out[&elapsed];
    assert_eq!((left.subjects, left.most_of_one()), (2, 9_000.0));
    assert_eq!(cut.entries[&all].size(), whole.entries[&all].size() + 10_000.0);
    let runs = |totals: &CollectedQueryRuntimeTotals| totals.executions.parse::<u64>().unwrap();
    assert_eq!(runs(&totals), runs(&listed) + 900);
    assert_eq!((listed.query_identities.as_str(), totals.query_identities.as_str()), ("1", "3"));
}

#[tokio::test]
async fn scoped_query_and_catalog_replay_refuse_before_running_the_pipeline() {
    let queries = orders_history_capture().await;
    let (source, rows) = captures::table_storage();
    let catalog = ReadOnlyFixture::capture_selected(
        source,
        rows,
        302,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let original = catalog.verified_original().unwrap();
    let engine = catalog.source().target.engine();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&engine).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let mut ids: Vec<_> = full.engines().map(|engine| engine.id()).collect();
    ids.reverse();
    let reordered = culprit_portable_roster::builtin_subset(&ids).unwrap();
    let replayed = analyze_catalog_originals_in(
        &original,
        &[&original],
        &pipeline,
        &reordered,
        reordered.require(&engine).unwrap(),
    )
    .unwrap();
    let admitted = analyze_catalog_originals_in(&original, &[&original], &pipeline, &full, owner).unwrap();
    assert_eq!(serde_json::to_vec(&replayed.report).unwrap(), serde_json::to_vec(&admitted.report).unwrap());
    assert_eq!(serde_json::to_vec(&replayed.limitations).unwrap(), serde_json::to_vec(&admitted.limitations).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let pipeline = pipeline.with_prepare(Arc::new(NeverPrepare));
    let error = analyze_in(&queries, None, &pipeline, &excluded).unwrap_err();
    assert_owner_refusal(error, &excluded, queries.source().target.engine());
    let Err(error) = analyze_catalog_originals_in(&original, &[&original], &pipeline, &excluded, owner) else {
        panic!("catalog owner must be admitted by the operation roster")
    };
    assert_owner_refusal(error, &excluded, engine);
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

fn local_settings(target: CollectionTarget) -> CollectionDescription {
    let member = SharedResourceIdentity {
        engine: target.engine(),
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new("node-1"),
    };
    let mut source = snapshot_source(target, "settings", SnapshotDataset::Settings, 0);
    source.partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("generation-1".into()) };
    source
}

#[test]
fn shared_cluster_catalogs_do_not_make_settings_portable_across_nodes() {
    let engine = culprit_portable_roster::engine_ids::YUGABYTE;
    let policy = captures_of(&engine).catalog_policy();
    let mut database =
        culprit_model::identity::DatabaseIdentity::server(engine, "orders", "cluster.example.test", 5433, None);
    let without = local_settings(database.clone().into());
    let tables = snapshot_source(without.target.clone(), "tables", SnapshotDataset::Tables, 0);
    assert!(qualify(&policy, &without, &tables).is_some(), "the address says which cluster it is");
    assert!(places(&without).contains(&tables.partition));
    database.incarnation = Some("orders-owner".into());
    let primary = local_settings(database.into());
    let tables = snapshot_source(primary.target.clone(), "tables", SnapshotDataset::Tables, 0);
    let global_settings = snapshot_source(primary.target.clone(), "settings", SnapshotDataset::Settings, 0);
    assert!(qualify(&policy, &primary, &tables).is_some());
    assert!(qualify(&policy, &primary, &global_settings).is_none());
    assert!(qualify(&policy, &primary, &primary).is_some());
    let mut other = primary.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut other.partition else { unreachable!() };
    *epoch = Some("generation-2".into());
    assert!(other.partition_is_consistent());
    assert!(qualify(&policy, &primary, &other).is_none());
}

/// The address says which database it is where the engine gives it no incarnation. A read that names its server process
/// is no worse than one that doesn't.
#[test]
fn catalogs_of_one_address_belong_together_unless_they_name_two_server_processes() {
    use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};
    for (engine, format, version) in [
        (POSTGRES, NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings), "180000"),
        (MYSQL, NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4.6"),
    ] {
        let policy = captures_of(&engine).catalog_policy();
        let of = |host: &str| -> CollectionTarget {
            culprit_model::identity::DatabaseIdentity::server(engine.clone(), "orders", host, 5432, None).into()
        };
        let here = of("orders.example.test");
        let tables = snapshot_source(here.clone(), "tables", SnapshotDataset::Tables, 0);
        let indexes = snapshot_source(here.clone(), "indexes", SnapshotDataset::Indexes, 0);
        assert!(qualify(&policy, &tables, &indexes).is_some(), "{engine}");
        let elsewhere = snapshot_source(of("other.example.test"), "indexes", SnapshotDataset::Indexes, 0);
        assert!(qualify(&policy, &tables, &elsewhere).is_none(), "{engine}");

        let process_of = |server: &str, epoch: &str| SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine.clone(),
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("orders-server"),
                native: NativeIdentity::new(server),
            }),
            epoch: Some(epoch.into()),
        };
        let process = |epoch: &str| process_of("orders-member", epoch);
        let settings_in = |partition: SourcePartition| {
            let mut source = snapshot_source(here.clone(), "settings", SnapshotDataset::Settings, 0);
            let SourceObservation::Snapshot { snapshot, .. } = source.observation else { panic!() };
            let execution = NativeReadContext {
                target: here.clone(),
                partition,
                observed_from: snapshot.observed_from.clone(),
                observed_until: snapshot.observed_until.clone(),
                database_writable: Some(true),
            };
            let context = NativeSettingsContext { format, version: version.into() };
            source.observation = SourceObservation::snapshot_acquisition(snapshot, execution, Some(context));
            assert!(source.partition_is_consistent(), "{engine}");
            source
        };
        let settings_of = |epoch: &str| settings_in(process(epoch));
        let settings = settings_of("first");
        assert!(qualify(&policy, &tables, &settings).is_some(), "{engine}: only one of them names its process");
        assert!(qualify(&policy, &settings, &tables).is_some(), "{engine}");
        assert!(qualify(&policy, &settings, &settings_of("first")).is_some(), "{engine}");
        let restarted = settings_of("second");
        assert!(qualify(&policy, &settings, &restarted).is_some(), "{engine}: many settings only change that way");
        let other_server = settings_in(process_of("another-member", "first"));
        assert!(qualify(&policy, &settings, &other_server).is_none(), "{engine}: it took over the address");

        // What one process counted is about the tables of the database, and never about another process.
        let mut counted = tables.clone();
        counted.partition = process("first");
        assert!(qualify(&policy, &counted, &indexes).is_some(), "{engine}");
        assert!(qualify(&policy, &indexes, &counted).is_none(), "{engine}");
        assert!(qualify(&policy, &counted, &restarted).is_none(), "{engine}: the settings of a process that ended");
        let unnamed = snapshot_source(here.clone(), "settings", SnapshotDataset::Settings, 0);
        assert!(qualify(&policy, &counted, &unnamed).is_none(), "{engine}: nobody knows whose settings these are");

        // The collector looks for them where they are filed.
        assert_eq!(places(&tables), [SourcePartition::Target], "{engine}");
        assert_eq!(places(&settings), [SourcePartition::Target, process("first")], "{engine}");
        assert_eq!(places(&counted), [process("first"), SourcePartition::Target], "{engine}");
        counted.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(places(&counted).is_empty(), "{engine}: nobody knows which process this was");
    }
}

#[test]
fn only_the_history_acquisition_can_qualify_settings_from_a_specific_local_owner() {
    let (mut primary, _) = captures::orders_history();
    let policy = captures_of(&primary.target.engine()).catalog_policy();
    let mut local = local_settings(primary.target.clone());
    let SourceObservation::QueryHistory(history) = &mut primary.observation else { unreachable!() };
    history.acquisition_owner = None;
    assert!(qualify(&policy, &primary, &local).is_none());
    let SourceObservation::QueryHistory(history) = &mut primary.observation else { unreachable!() };
    let mut acquisition = local.snapshot_read_context().unwrap();
    acquisition.database_writable = Some(true);
    history.acquisition_owner = Some(Box::new(acquisition));
    assert!(qualify(&policy, &primary, &local).is_some());
    let SourcePartition::InstanceLocal { member: Some(node), .. } = &mut local.partition else { unreachable!() };
    node.native = NativeIdentity::new("node-2");
    assert!(local.partition_is_consistent());
    assert!(qualify(&policy, &primary, &local).is_none());
}

#[tokio::test]
async fn standalone_catalog_keeps_tables_with_an_unqualified_partial_companion() {
    let mut pg = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "orders",
        "orders.example.test",
        5432,
        None,
    );
    pg.incarnation = Some("orders-owner".into());
    let target: CollectionTarget = pg.into();
    let tables = snapshot_source(target.clone(), "native-tables", SnapshotDataset::Tables, 1);
    let table = crate::Observation::from_counters(
        tables.source.clone(),
        NativeCounterSet {
            identity: NativeIdentity::new("orders"),
            scope: culprit_model::MeasurementScope::Database,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [("schema_name".into(), "public".into()), ("table_name".into(), "orders".into())].into(),
        },
    )
    .unwrap();
    let tables = ReadOnlyFixture::capture_selected(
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
    let partial = ReadOnlyFixture::capture_selected(
        columns,
        vec![],
        435,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let qualified = column_catalog(target, "order_id", 436).await;
    let tables = tables.verified_original().unwrap();
    let partial = partial.verified_original().unwrap();
    let qualified = qualified.verified_original().unwrap();
    let mut inconsistent_source = partial.source().clone();
    inconsistent_source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("other-instance"),
            native: NativeIdentity::new("other-process"),
        }),
        epoch: None,
    };
    assert!(!inconsistent_source.partition_is_consistent());
    // The writer cannot seal an inconsistent partition. Exercise the reader's structural gate
    // with an authenticated receipt whose decoded header has been substituted.
    let inconsistent = NativeProjection { source: &inconsistent_source, ..partial.clone() };
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let full = culprit_portable_roster::builtin_roster();
    let tables_only = analyze_catalog_originals_in(
        &tables,
        &[&tables],
        &pipeline,
        &full,
        full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
    )
    .unwrap();
    assert_eq!(tables_only.report.snapshot.tables[0].name, "orders");
    let objects = [culprit_model::finding::CatalogObjectRef::Table { schema: "public".into(), table: "orders".into() }];
    let (links, unlinked) = tables_only.provenance.references(&[&tables], &objects).unwrap().finish();
    assert_eq!((links, unlinked), (vec![tables.reference(0).unwrap()], None));
    assert!(tables_only.provenance.references(&[&qualified], &objects).is_err());
    assert!(tables_only.provenance.references::<TelemetryRecord>(&[], &objects).is_err());
    let expected_report = digest(&serde_json::to_vec(&tables_only.report).unwrap());
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    for (roster, matches_saved_catalog) in [(&full, true), (&narrow, false)] {
        let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let primary_only = analyze_catalog_originals_in(&tables, &[&tables], &pipeline, roster, owner).unwrap();
        let originals: [&NativeProjection<'_>; 2] = [&tables, &partial];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.issues(), [culprit_model::derived_diagnosis::DerivedContextIssue::UnqualifiedCatalogScope]);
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

        let originals: [&NativeProjection<'_>; 2] = [&tables, &qualified];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.inputs(), [0, 1]);
        assert!(context.issues().is_empty());
        let analysis = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).unwrap();
        assert_eq!(analysis.companion_inputs, [1]);
        assert_eq!(analysis.report.snapshot.columns[0].name, "order_id");

        let originals: [&NativeProjection<'_>; 2] = [&tables, &inconsistent];
        let expected = Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity));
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
        digests: Default::default(),
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(source.source.clone(), ObjectDefinitionFact::NativeCatalog(Box::new(definition)))
            .unwrap(),
    );
    ReadOnlyFixture::capture_selected(
        source,
        vec![row],
        sequence,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await
}

async fn foreign_column_catalog() -> EvidenceCapture {
    use crate::facts::{EngineFact, MssqlFact};
    let mut target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "orders",
        "orders.example.test",
        1433,
        None,
    );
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
    ReadOnlyFixture::capture_selected(
        source,
        vec![row],
        411,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await
}

#[tokio::test]
async fn catalog_context_is_bound_to_its_primary_receipt_before_roster_lookup() {
    let (source, rows) = captures::orders_history();
    let families = [
        EvidenceFamily::QueryDefinitions,
        EvidenceFamily::PlanDefinitions,
        EvidenceFamily::QueryRuntime,
        EvidenceFamily::QueryWaits,
    ];
    let columns = column_catalog(source.target.clone(), "observed_column", 433).await;
    let first =
        ReadOnlyFixture::capture_selected(source.clone(), rows.clone(), 434, "2020-01-01T12:00:00Z", &families).await;
    let later = ReadOnlyFixture::capture_selected(source, rows, 435, "2020-01-01T13:00:00Z", &families).await;
    let columns = columns.verified_original().unwrap();
    let first = first.verified_original().unwrap();
    let other = later.verified_original().unwrap();
    assert_eq!(first.source().target, other.source().target);
    assert_ne!(first.original(), other.original());
    let context =
        catalogs::CatalogContext::from_originals_in(&first, &[&columns], &culprit_portable_roster::builtin_roster())
            .unwrap();
    assert_eq!(context.inputs(), [0]);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ] {
        let error =
            analyze_original_with_catalogs_in(&other, later.range_id(), &pipeline, &context, &roster).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn scoped_query_and_operational_replay_require_the_catalogs_exact_target() {
    let (source, rows) = captures::orders_history();
    let target = source.target.clone();
    let foreign = foreign_column_catalog().await;
    let same = column_catalog(target.clone(), "observed_column", 412).await;
    let foreign_original = foreign.verified_original().unwrap();
    let same = same.verified_original().unwrap();
    let foreign = catalogs::CatalogContext::from_catalog_primary_in(
        &foreign_original,
        &[&foreign_original],
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert_eq!(foreign.projected_datasets(), [SnapshotDataset::Columns]);
    let standalone =
        catalogs::CatalogContext::from_catalog_primary_in(&same, &[&same], &culprit_portable_roster::builtin_roster())
            .unwrap();
    let mut other_target = target.clone();
    let CollectionTarget::Database(database) = &mut other_target else { panic!("expected database target") };
    database.incarnation = Some("different-generation".into());
    let other_target = column_catalog(other_target, "different_generation", 418).await;
    let other_target = other_target.verified_original().unwrap();
    let other_target = catalogs::CatalogContext::from_catalog_primary_in(
        &other_target,
        &[&other_target],
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();

    let primary = ReadOnlyFixture::capture_selected(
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
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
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
    for roster in
        [&roster, &culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()]
    {
        let result = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &standalone, roster);
        assert!(
            matches!(result, Err(error) if error.detail == Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
        );
    }
    let mut foreign_was_projected = false;
    let refused =
        analyze_original_for_findings(&original, primary.range_id(), &pipeline, &foreign, &roster, &mut |report| {
            foreign_was_projected |= report.snapshot.columns.iter().any(|column| column.name == "foreign_only");
            Ok(())
        });
    assert!(
        matches!(refused, Err(ref error) if error.detail == Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
    );
    assert!(!foreign_was_projected);
    let refused = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &other_target, &roster);
    assert!(matches!(refused, Err(ref error) if error.detail ==
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))));

    let (counter_source, counter_rows) = captures::statement_work();
    let counters = ReadOnlyFixture::capture_selected(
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
        None,
        &roster,
    )
    .unwrap();
    assert!(matches!(output, statement_counters::StatementCounterOutcome::CounterOnly { .. }));
    let Err(error) =
        statement_counters::analyze_statement_counters_in(&counters, &[&counters], &pipeline, &foreign, None, &roster)
    else {
        panic!("counter-only replay accepted a foreign catalog");
    };
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));

    // Checks read the operational capture of SQL Server. Here it owns what was foreign to the query.
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&mssql)).unwrap();
    let owner = roster.require(&mssql).unwrap();
    let scope = RetainedAccess::resolve(&roster, owner.id()).unwrap();
    let target = foreign_original.source().target.clone();
    let operation = ReadOnlyFixture::capture_selected(
        snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0),
        vec![],
        414,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let operation = operation.verified_original().unwrap();
    let operation_catalogs =
        catalogs::CatalogContext::from_originals_with(&operation, &[&foreign_original], scope).unwrap();
    let admitted = analyze_operational_original_in(&operation, &operation_catalogs, &pipeline, &roster, owner).unwrap();
    assert!(admitted.report.snapshot.columns.iter().any(|column| column.name == "foreign_only"));
    let other =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    // `standalone` belongs to another engine, and `foreign` to another capture of the same database.
    for (catalog, owner) in [(&operation_catalogs, other), (&standalone, owner), (&foreign, owner)] {
        let Err(error) = analyze_operational_original_in(&operation, catalog, &pipeline, &roster, owner) else {
            panic!("foreign catalog or handle reached retained operational projection");
        };
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[derive(Default)]
struct CheckScopeProbe(std::sync::Mutex<Vec<Vec<EngineId>>>);

impl crate::Check for CheckScopeProbe {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        self.0.lock().unwrap().push(engines.roster().engines().map(|owner| owner.id()).collect());
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("archive-check-scope").expect("declared check ID"),
            title: "Archive check scope".into(),
            category: culprit_model::finding::Category::Queries,
            engines: engines.ids(),
            requires: vec![culprit_model::Capability::GenericPlans],
            description: "Records the scope of archive check metadata".into(),
        }
    }

    fn run_in(
        &self,
        _: &Snapshot,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<crate::Finding> {
        vec![]
    }
}

#[tokio::test]
async fn retained_snapshot_uses_only_the_supplied_check_catalog() {
    let (source, rows) = captures::orders_history();
    let capture = ReadOnlyFixture::capture_selected(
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
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
        check.clone(),
        culprit_model::CheckEngines::Admitted(&culprit_portable_roster::builtin_roster()),
    );
    let catalogs = catalogs::CatalogContext::default();
    let inspect_missing = |reports: &mut Vec<Vec<u8>>, report: &crate::Report| {
        reports.push(serde_json::to_vec(&report.snapshot.server.missing).unwrap());
        Ok(())
    };

    let full_roster = culprit_portable_roster::builtin_roster();
    let expected_owners = full_roster.engines().map(|engine| engine.id()).collect::<Vec<_>>();
    check.0.lock().unwrap().clear();
    let mut full = vec![];
    analyze_original_for_findings(&original, capture.range_id(), &pipeline, &catalogs, &full_roster, &mut |report| {
        let assessment = report
            .assessments
            .iter()
            .find(|assessment| assessment.check == "archive-check-scope")
            .expect("the extension must be assessed");
        assert_eq!(assessment.title, "Archive check scope");
        assert_eq!(assessment.status, culprit_model::check_evidence::CheckStatus::Unavailable);
        assert!(assessment.assessed_queries.is_empty());
        let reason = assessment.reason.as_ref().expect("an unavailable check says why");
        assert_eq!(reason.text(), "This query capture does not include the evidence needed for this assessment.");
        let recipe = serde_json::to_value(reason.source()).unwrap();
        let sentences = recipe["messages"].as_array().expect("our own sentence carries its recipe");
        let keys = sentences.iter().map(|sentence| sentence["key"].as_str().unwrap()).collect::<Vec<_>>();
        assert_eq!(keys, ["engine.collected_analysis.not_captured"]);
        inspect_missing(&mut full, report)
    })
    .unwrap();
    assert_eq!(full.len(), 1);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope == &expected_owners), "{calls:?}");

    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let mut scoped_missing = vec![];
    check.0.lock().unwrap().clear();
    analyze_original_for_findings(&original, capture.range_id(), &pipeline, &catalogs, &roster, &mut |report| {
        inspect_missing(&mut scoped_missing, report)
    })
    .unwrap();
    assert_eq!(scoped_missing, full);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope.as_slice() == [culprit_portable_roster::engine_ids::POSTGRES]), "{calls:?}");
}

async fn revision_capture() -> EvidenceCapture {
    let revision = crate::analysis::views::incident_history::tests::first();
    let scope = &revision.episode.scope;
    let parent = revision.episode.latest.capture_ref();
    let source = CollectionDescription {
        target: scope.target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: revision.controller_version,
            parent: parent.clone(),
            step_id: digest(b"retained-revision-step"),
            analyzed_at: revision.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(scope.binding_key().unwrap(), scope.clone())].into(),
        }),
    };
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: revision.controller_version,
        target: scope.target.clone(),
        input: parent,
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![revision.episode.clone()],
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let row = crate::Observation::sample(
        DIAGNOSTICS_SOURCE,
        revision.id.clone(),
        crate::ObservationBody::DiagnosticRevision(Box::new(revision)),
    );
    ReadOnlyFixture::capture_selected(
        source,
        vec![TelemetryRecord::Operational(row), TelemetryRecord::DiagnosticCheckpoint(checkpoint)],
        489,
        "2020-01-01T12:00:02Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await
}

#[tokio::test]
async fn exported_and_sparse_revision_rows_must_keep_the_original_controller_clock() {
    use crate::retained_synthesis::incident_history::bind_original;
    let capture = revision_capture().await;
    let original = capture.verified_original().unwrap();
    let row = original.records()[0].row();
    let export =
        |record| <TelemetryRecord as culprit_protocol::CaptureExport>::export(original.source(), &row.capture, record);
    let bind =
        |point: &ExportedRecord| bind_original(original.source(), original.original(), &[(point, 0)], false).map(drop);
    assert_eq!(export(row.record.clone()).unwrap(), *row);
    row.record.validate_retained_native_row(original.source()).unwrap();
    bind(row).unwrap();

    let mut changed = row.clone();
    let TelemetryRecord::Operational(point) = &mut changed.record else { panic!("expected revision") };
    let crate::ObservationBody::DiagnosticRevision(revision) = &mut point.body else { panic!("expected revision") };
    // Analysis time is external to the revision ID. A valid row still needs its owning capture.
    revision.analyzed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:01.000000001Z").unwrap();
    assert!(revision.is_valid());
    let mut admitted = Vec::new();
    if export(changed.record.clone()).is_ok() {
        admitted.push("export");
    }
    if changed.record.validate_retained_native_row(original.source()).is_ok() {
        admitted.push("native replay");
    }
    if bind(&changed).is_ok() {
        admitted.push("sparse history");
    }
    assert!(admitted.is_empty(), "changed analysis time accepted by {admitted:?}");
}

/// It has no revision there, so the rest would look like everything that the sample found.
#[tokio::test]
async fn a_history_names_the_incidents_that_did_not_take_their_step() {
    use crate::retained_synthesis::incident_history::{
        explain_revisions, misses_an_incident, retained, say_what_is_missing,
    };
    use culprit_protocol::DiagnosisRefusal;

    let capture = revision_capture().await;
    let original = capture.verified_original().unwrap();
    let mut source = original.source().clone();
    let SourceObservation::Diagnostics(header) = &mut source.observation else { panic!("expected a diagnosis") };
    let (incident, rule) = ("a".repeat(64), Some(String::from("diagnostic.commit.size")));
    let missing = DiagnosisRefusal::Unfollowed { incident: incident.clone(), opened_by: "LockWait".into(), rule };
    let without_a_question = DiagnosisRefusal::Incident { incident, rule: None };
    header.refusals = [without_a_question.clone()].into();
    assert!(!misses_an_incident(&source) && !misses_an_incident(original.source()));
    let SourceObservation::Diagnostics(header) = &mut source.observation else { unreachable!() };
    header.refusals = [missing.clone(), without_a_question].into();
    assert!(misses_an_incident(&source));
    let mut report = explain_revisions(retained(&original).unwrap().entries(), true).unwrap();
    let before = report.limitations.len();
    say_what_is_missing(&source, &mut report).unwrap();
    let said = culprit_checks::following::missing_step(&missing).unwrap().render();
    assert!(said.contains("LockWait") && said.contains("diagnostic.commit.size"), "{said}");
    assert_eq!(report.limitations[before..], [said]);
}

#[tokio::test]
async fn reopened_incidents_require_the_original_history_links_and_source_metadata() {
    use crate::retained_synthesis::incident_history::{explain_revisions, retained};
    use culprit_evidence::{analytical::evidence::EvidenceDomain, reader_contract::archive::ArchiveDomain};

    let capture = revision_capture().await;
    let original = capture.verified_original().unwrap();
    let revisions = retained(&original).unwrap();
    let [(_, reference)] = revisions.entries() else { panic!("expected one revision") };
    let entry = explain_revisions(revisions.entries(), true).unwrap().entries.remove(0);
    let mut description = crate::derived_diagnosis::tests::description();
    description.inputs[0].capture = reference.capture_ref();
    description.analysis_id = description.expected_analysis_id().unwrap();
    assert!(description.is_valid());
    let copy = NativeRange::public_copy(&original.records()[0].row().record).unwrap().unwrap();
    let bind = |entry: &culprit_protocol::reports::incident_history_report::IncidentHistoryEntry| {
        NativeRange::bind_revision(original.source(), reference, &copy, entry, &description)
    };
    bind(&entry).unwrap();

    let mut contextual = entry.clone();
    let mut extra = contextual.evidence[0].clone();
    extra.capture = reference.capture_ref();
    extra.reference = Some(reference.clone());
    contextual.evidence.push(extra.clone());
    bind(&contextual).unwrap();
    contextual.evidence.push(extra);
    assert!(bind(&contextual).is_err(), "a selected context row may not be repeated");

    for change in ["source", "scope", "count", "recipe", "version", "missing", "substituted", "extra"] {
        let mut stale = entry.clone();
        match change {
            "source" => stale.source.push_str("-other"),
            "scope" => stale.scope = culprit_model::MeasurementScope::Server,
            "count" => stale.input_references += 1,
            "recipe" => stale.followup_recipe = Some("unrelated".to_owned()),
            "version" => stale.followup_recipe_version = Some(8),
            "missing" => {
                stale.evidence.remove(0);
            }
            "substituted" => stale.evidence[0].reference.as_mut().unwrap().payload_sha256 = digest(b"other").into(),
            "extra" => {
                let mut other = stale.evidence[0].clone();
                other.reference.as_mut().unwrap().payload_sha256 = digest(b"other").into();
                stale.evidence.push(other);
            }
            _ => unreachable!(),
        }
        assert!(stale.matches_revision(reference, DIAGNOSTICS_SOURCE), "{change}");
        assert!(bind(&stale).is_err(), "{change}");
    }
}

#[tokio::test]
async fn revision_preparation_verifies_the_borrowed_digest_before_owner_admission() {
    use crate::retained_synthesis::ChecksSynthesizer;
    use culprit_evidence::original_projection::SelectedOriginals;

    let capture = revision_capture().await;
    let original = capture.verified_original().unwrap();
    let service = ChecksSynthesizer::new(Arc::new(crate::analysis::Pipeline::builtin()), "revision-proof").unwrap();
    let prepare = |input: &NativeProjection<'_>, roster: &Roster| {
        let originals: [&NativeProjection<'_>; 1] = [input];
        let selected = SelectedOriginals::check(&originals).unwrap();
        service.prepare(selected, roster, Default::default()).map(drop)
    };
    let admitted = culprit_portable_roster::builtin_roster();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let mut borrowed = original.clone();
    prepare(&borrowed, &admitted).unwrap();
    assert_owner_refusal(prepare(&borrowed, &excluded).unwrap_err(), &excluded, original.source().target.engine());

    let row = &original.records()[0];
    borrowed.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"unrelated payload"));
    for roster in [&admitted, &excluded] {
        let error = prepare(&borrowed, roster).expect_err("the invalid receipt must fail before roster admission");
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn referenced_rows_keep_exact_ordinals_across_reordering_and_explicit_gaps() {
    use culprit_evidence::original_projection::references::ReferencedRows;

    let (source, rows) = captures::orders_history();
    let capture =
        ReadOnlyFixture::capture_selected(source, rows, 490, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let original = capture.verified_original().unwrap();
    let first = original.reference(0).unwrap();
    let second = original.reference(1).unwrap();
    let stream = TelemetryStream::QueryRuntime;
    let count = original.captured_rows(stream).unwrap();
    let mut borrowed = original.clone();
    borrowed.rows.remove(0);
    borrowed.rows.reverse();
    assert!(ReferencedRows::bind(&borrowed, stream, count, |row| Ok(&row.record)).is_err());

    let gaps = [EvidenceGap {
        stream: Some(stream),
        batch_id: Some(first.batch_id.clone()),
        row_ordinal: Some(first.row_ordinal + 1),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    borrowed.gaps = &gaps;
    let selected = ReferencedRows::bind(&borrowed, stream, count, |row| Ok(&row.record)).unwrap();
    assert!(!selected.is_read_complete());
    assert_eq!(selected.entries()[0].1, second);
    assert_eq!(selected.resolve(&second).unwrap(), &original.records()[1].row().record);
    assert!(selected.resolve(&first).is_err());
    let mut foreign = second.clone();
    foreign.manifest_sha256 = digest(b"another manifest").into();
    assert!(selected.resolve(&foreign).is_err());
    assert!(ReferencedRows::bind(&borrowed, stream, count - 1, |row| Ok(&row.record)).is_err());
}

#[tokio::test]
async fn detached_journal_positions_match_archive_receipts_even_across_gaps_and_reordering() {
    use culprit_evidence::original_projection::references::ReferencedRows;
    use culprit_protocol::captured_snapshot::CapturedStreamRows;

    let (source, rows) = captures::orders_history();
    let capture =
        ReadOnlyFixture::capture_selected(source, rows, 493, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let original = capture.verified_original().unwrap();
    let stream = TelemetryStream::QueryRuntime;
    let count = original.captured_rows(stream).unwrap();
    let population = CapturedStreamRows { stream, rows: count };
    let archive = ReferencedRows::bind(&original, stream, count, |row| Ok(&row.record)).unwrap();
    let rows = original.records().iter().rev().map(|record| (record.row(), record.row_ordinal())).collect::<Vec<_>>();
    let journal =
        ReferencedRows::from_exports(original.source(), original.original(), population.clone(), &rows, true, |row| {
            Ok(&row.record)
        })
        .unwrap();
    assert_eq!(archive.entries(), journal.entries());
    let partial = ReferencedRows::from_exports(
        original.source(),
        original.original(),
        population.clone(),
        &rows[..1],
        false,
        |row| Ok(&row.record),
    )
    .unwrap();
    assert!(!partial.is_read_complete());
    assert_eq!(partial.entries().first(), archive.entries().last());

    let rejected = |receipt: &culprit_protocol::DiagnosticCaptureRef, selected: &[(&ExportedRecord, u32)], complete| {
        ReferencedRows::from_exports(original.source(), receipt, population.clone(), selected, complete, |row| {
            Ok(&row.record)
        })
        .is_err()
    };
    let [(a, first), (b, second), ..] = rows.as_slice() else { panic!("expected multiple runtime observations") };
    assert!(rejected(original.original(), &[(a, *first), (b, *first)], false));
    assert!(rejected(original.original(), &[(a, *first), (a, *second)], false));
    assert!(rejected(original.original(), &[(a, count)], false));
    assert!(rejected(original.original(), &rows[..1], true));
    let mut foreign = original.original().clone();
    foreign.source_scope_id = digest(b"foreign scope");
    assert!(rejected(&foreign, &[], false));
}

#[tokio::test]
async fn commit_inputs_use_the_native_row_ordinal_even_when_delivery_reorders_the_frame() {
    use culprit_evidence::original_projection::commit_pipeline::CommitEvidence;

    let (source, rows) = captures::blocking_context();
    let at = source.observation.activity().unwrap().observed_from.clone();
    let capture =
        ReadOnlyFixture::capture_selected(source, rows, 478, &at, &[EvidenceFamily::ActivityObservations]).await;
    let original = capture.verified_original().unwrap();
    let mut reordered = original.clone();
    reordered.rows.reverse();
    let primary = original.reference(0).unwrap();
    let inputs = CommitEvidence::<_, crate::Observation, crate::telemetry::ReplicationObservation>::select(
        &[&reordered],
        &primary,
    )
    .unwrap();
    assert!(inputs.snapshots().is_empty());
    let input = inputs.primary();
    assert_eq!(input.records().len(), 2);
    for (index, ordinal) in [1, 0].into_iter().enumerate() {
        let receipt = input.reference(index).unwrap();
        assert_eq!(receipt.row_ordinal, ordinal);
        assert_eq!(receipt, original.reference(ordinal as usize).unwrap());
        receipt.validate_canonical_record(input.source(), &input.records()[index].row().record).unwrap();
    }
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&input.source().target.engine()).unwrap();
    let report = crate::analysis::commit_pipeline::explain_in(
        &[input],
        &primary,
        culprit_model::engine_access::EngineAccess::admitted(owner),
    )
    .unwrap();
    assert_eq!(report.original, primary);
}

#[tokio::test]
async fn incident_resolution_requires_one_canonical_row_at_a_possible_original_position() {
    use culprit_evidence::original_projection::references::ReferenceIndex;
    use culprit_protocol::DiagnosticEvidenceRef;

    let (source, rows) = captures::orders_history();
    let fixture = ReadOnlyFixture::capture_at(source, rows, 480, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
    let read = fixture.read_selected(&[EvidenceFamily::QueryRuntime], EvidenceReadBudget::default()).await;
    let skipped = fixture.read_selected(&[EvidenceFamily::QueryDefinitions], EvidenceReadBudget::default()).await;
    let original = read.verified_original().unwrap();
    let skipped = skipped.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let row = &original.records()[0];
    assert_eq!(skipped.original(), original.original());
    let absent: &[&NativeProjection<'_>] = &[];
    assert!(ReferenceIndex::new(absent).resolve(&reference).unwrap().is_none());
    assert!(ReferenceIndex::new(&[&skipped]).resolve(&reference).unwrap().is_none());
    let selected: [&NativeProjection<'_>; 1] = [&original];
    let index = ReferenceIndex::new(&selected);
    assert_eq!(index.resolve(&reference).unwrap().unwrap().1, 0);
    assert!(index.capture(original.original()).unwrap().is_some());
    let response = index.reopen(&original);
    assert_eq!(response.position(&reference).unwrap(), Some(0));
    assert!(std::ptr::eq(response.record(&reference).unwrap().unwrap(), &row.row().record));
    let without_the_row = [&skipped];
    let without_the_row = ReferenceIndex::new(&without_the_row);
    assert!(without_the_row.capture(skipped.original()).unwrap().is_some());
    assert!(without_the_row.reopen(&skipped).record(&reference).unwrap().is_none());
    let mut foreign = reference.clone();
    foreign.capture.observation_id = "another-recording".into();
    foreign.batch_id = culprit_protocol::batch_id(&foreign.capture.observation_id, foreign.stream).unwrap();
    assert!(foreign.is_valid());
    assert!(index.resolve(&foreign).unwrap().is_none(), "no such capture was reopened");
    assert!(response.record(&foreign).is_err(), "a selected result cannot borrow any other capture");

    let mut stale = reference.clone();
    stale.payload_sha256 = digest(b"foreign payload").into();
    assert!(index.resolve(&stale).is_err());
    assert!(response.record(&stale).is_err());
    let mut replaced = reference.capture_ref();
    replaced.manifest_sha256 = digest(b"another manifest").into();
    assert!(index.capture(&replaced).is_err());
    assert_eq!(index.resolve(&reference).unwrap().unwrap().1, 0);
    assert!(ReferenceIndex::new(&[&original, &original]).resolve(&reference).is_err());
    let mut reordered = original.clone();
    reordered.rows.reverse();
    let (_, position) = ReferenceIndex::new(&[&reordered]).resolve(&reference).unwrap().unwrap();
    assert_eq!(position, reordered.records().len() - 1);

    let mut accepted = Vec::new();
    let mut reject = |case, input: &NativeProjection<'_>, pointer: &DiagnosticEvidenceRef| {
        if ReferenceIndex::new(&[input]).resolve(pointer).is_ok() {
            accepted.push(case);
        }
    };
    let valid = || original.clone();
    let mut outside = reference.clone();
    outside.row_ordinal = original.captured_rows(reference.stream).unwrap();
    reject("out of range", &valid(), &outside);

    let mut duplicate = valid();
    duplicate.rows.push(crate::evidence::OriginalProjectionRecord::new(
        row.row(),
        row.row_ordinal(),
        row.native_payload_sha256().into(),
    ));
    reject("duplicate position", &duplicate, &reference);

    // Replaying the same native measurement at a second valid position leaves the
    // requested ordinal unique but makes the stream's record identity ambiguous.
    let mut repeated = valid();
    let next = original.records()[1].row_ordinal();
    assert_ne!(next, row.row_ordinal());
    repeated.rows[1] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), next, row.native_payload_sha256().into());
    reject("repeated record at another ordinal", &repeated, &reference);
    let at_next = repeated.reference(1).unwrap();
    assert_eq!(at_next.record_id, reference.record_id);
    reject("second occurrence of the same record", &repeated, &at_next);

    let mut changed = row.row().clone();
    let TelemetryRecord::QueryRuntime(measurement) = &mut changed.record else { panic!("runtime") };
    measurement.executions = culprit_model::Counter::new(4567);
    let mut substituted = valid();
    substituted.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(&changed, row.row_ordinal(), row.native_payload_sha256().into());
    reject("substituted body with copied digest", &substituted, &reference);

    let mut missing = valid();
    missing.rows.remove(0);
    reject("missing complete row", &missing, &reference);
    let gaps = [EvidenceGap {
        stream: Some(reference.stream),
        batch_id: Some(reference.batch_id.clone()),
        row_ordinal: Some(reference.row_ordinal + 1),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    missing.gaps = &gaps;
    assert!(ReferenceIndex::new(&[&missing]).resolve(&reference).unwrap().is_none());
    reject("out of range despite gap", &missing, &outside);
    let wrong_gap = [EvidenceGap { row_ordinal: Some(reference.row_ordinal + 2), ..gaps[0].clone() }];
    missing.gaps = &wrong_gap;
    reject("unrelated gap", &missing, &reference);
    assert!(accepted.is_empty(), "accepted invalid incident evidence: {accepted:?}");
}

#[tokio::test]
async fn borrowed_query_analysis_distinguishes_unselected_runtime_from_an_empty_original_batch() {
    let (source, rows) = captures::orders_history();
    let definitions = ReadOnlyFixture::capture_selected(
        source.clone(),
        rows,
        462,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::QueryDefinitions],
    )
    .await;
    let empty =
        ReadOnlyFixture::capture_selected(source, vec![], 463, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    assert!(definitions.is_read_complete() && empty.is_read_complete());
    assert_eq!(definitions.captured_rows(TelemetryStream::QueryRuntime), None);
    assert_eq!(empty.captured_rows(TelemetryStream::QueryRuntime), Some(0));
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let roster = culprit_portable_roster::builtin_roster();
    let measured = analyze_in(&empty, None, &pipeline, &roster).unwrap();
    assert_eq!(measured.analyses[0].runtime_totals.as_ref().unwrap().executions, "0");
    let unavailable = analyze_in(&definitions, None, &pipeline, &roster).unwrap();
    assert!(unavailable.analyses[0].runtime_totals.is_none());
    assert!(unavailable.analyses[0].workload.is_none());
    assert!(unavailable.analyses[0].limitations.iter().any(|entry| {
        entry.reason == culprit_model::derived_diagnosis::CollectedAnalysisLimit::RuntimeDenominatorUnavailable
    }));
}

/// The state of the check of heavy statements in the analysis of such a history without a workload. A check that waits for
/// another capture is always silent.
async fn heavy_statements_of(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    families: &[EvidenceFamily],
) -> Option<culprit_model::check_evidence::CheckStatus> {
    let capture = ReadOnlyFixture::capture_selected(source, rows, 464, "2020-01-01T12:00:00Z", families).await;
    let original = capture.verified_original().unwrap();
    let (pipeline, roster) = (culprit_core::analysis::Pipeline::builtin(), culprit_portable_roster::builtin_roster());
    let catalogs = catalogs::CatalogContext::default();
    let analyses =
        analyze_original_with_catalogs_in(&original, capture.range_id(), &pipeline, &catalogs, &roster).unwrap();
    let [history] = analyses.as_slice() else { panic!("one group") };
    assert!(history.workload.is_none());
    let state = |check: &str| history.assessments.iter().find(|one| one.check == check).map(|one| one.status);
    assert_eq!(state("unused-index"), None);
    state("heavy-query")
}

fn history_of(source: &mut CollectionDescription) -> &mut culprit_protocol::QueryHistoryDescription {
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!("a query history") };
    history
}

const WHOLE_HISTORY: [EvidenceFamily; 4] = [
    EvidenceFamily::QueryDefinitions,
    EvidenceFamily::PlanDefinitions,
    EvidenceFamily::QueryRuntime,
    EvidenceFamily::QueryWaits,
];

/// Its reader learns that the checks of the statements had nothing to look at.
#[tokio::test]
async fn a_history_without_usable_rows_says_that_the_checks_of_the_statements_had_nothing() {
    let nothing = Some(culprit_model::check_evidence::CheckStatus::Unavailable);
    let (source, rows) = captures::orders_history();
    let mut of_unknown_group = source.clone();
    let history = history_of(&mut of_unknown_group);
    history.population_binding = culprit_protocol::QueryHistoryPopulationBinding::Unknown;
    history.population_catalog = None;
    assert_eq!(heavy_statements_of(of_unknown_group, rows.clone(), &WHOLE_HISTORY).await, nothing);

    let reason = culprit_model::plan::PayloadUnavailable::Restricted;
    let hidden_text = culprit_model::plan::DefinitionPayload::Unavailable { reason };
    let mut hidden = rows.clone();
    for row in &mut hidden {
        if let TelemetryRecord::QueryDefinition(definition) = row {
            definition.sql = hidden_text.clone();
        }
    }
    assert_eq!(heavy_statements_of(source.clone(), hidden, &WHOLE_HISTORY).await, nothing, "no text can be read");
    assert_eq!(heavy_statements_of(source, rows, &WHOLE_HISTORY[..2]).await, nothing, "the work wasn't read");
}

/// That nothing ran is an answer and no gap. A history that may have recorded only a part of the hour can't give it.
#[tokio::test]
async fn an_hour_in_which_nothing_ran_lists_no_check_as_unavailable() {
    use culprit_protocol::{IntervalRecording, PartlyRecorded};
    let (mut source, mut rows) = captures::orders_history();
    rows.retain(|row| !matches!(row, TelemetryRecord::QueryRuntime(_) | TelemetryRecord::QueryWaits(_)));
    assert_eq!(history_of(&mut source).recording, IntervalRecording::Throughout);
    assert_eq!(heavy_statements_of(source.clone(), rows.clone(), &WHOLE_HISTORY).await, None);

    history_of(&mut source).recording = IntervalRecording::MaybePartly { because: PartlyRecorded::Stopped };
    let nothing = Some(culprit_model::check_evidence::CheckStatus::Unavailable);
    assert_eq!(heavy_statements_of(source, rows, &WHOLE_HISTORY).await, nothing);
}

#[tokio::test]
async fn counter_only_replay_still_requires_the_issued_scope_positions_and_digests() {
    use culprit_model::derived_diagnosis::CollectedAnalysisLimit;
    use statement_counters::{StatementCounterOutcome, analyze_statement_counters_in};

    let (source, rows) = captures::statement_work();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        464,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let roster = culprit_portable_roster::builtin_roster();
    let catalogs = catalogs::CatalogContext::default();
    let analyze = |input: &NativeProjection<'_>| {
        analyze_statement_counters_in(input, &[input], &pipeline, &catalogs, None, &roster)
    };
    let valid = || original.clone();
    let StatementCounterOutcome::CounterOnly { limitations } = analyze(&valid()).unwrap() else { panic!() };
    assert!(limitations.contains(&CollectedAnalysisLimit::MissingQueryDefinition));
    assert!(!limitations.contains(&CollectedAnalysisLimit::RuntimeBounds));

    let mut accepted = Vec::new();
    let mut refuse = |case, input: &NativeProjection<'_>| match analyze(input) {
        Ok(_) => accepted.push(case),
        Err(error) => {
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
        }
    };
    let mut foreign = valid();
    foreign.receipt.source_scope_id = digest(b"another database");
    assert!(foreign.receipt.is_valid());
    refuse("foreign scope", &foreign);
    let row = &original.records()[0];
    let mut input = valid();
    input.rows[0] = crate::evidence::OriginalProjectionRecord::new(
        row.row(),
        original.records()[1].row_ordinal(),
        row.native_payload_sha256().into(),
    );
    refuse("duplicate position", &input);
    input.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"another payload"));
    refuse("wrong payload", &input);
    input.rows.remove(0);
    let gaps = [EvidenceGap {
        stream: Some(TelemetryStream::OperationalSamples),
        batch_id: Some(row.batch_id().into()),
        row_ordinal: Some(row.row_ordinal() + 1),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    input.gaps = &gaps;
    let StatementCounterOutcome::CounterOnly { limitations } = analyze(&input).unwrap() else { panic!() };
    assert!(limitations.contains(&CollectedAnalysisLimit::RuntimeBounds));
    assert!(accepted.is_empty(), "counter-only replay accepted: {accepted:?}");
}

#[tokio::test]
async fn distinct_valid_positions_cannot_count_the_same_native_runtime_or_wait_twice() {
    let (source, rows) = captures::orders_history();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        471,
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
    let pipeline = crate::analysis::Pipeline::builtin();
    let roster = culprit_portable_roster::builtin_roster();
    let analyze = |input: &NativeProjection<'_>| {
        analyze_original_with_catalogs_in(
            input,
            capture.range_id(),
            &pipeline,
            &catalogs::CatalogContext::default(),
            &roster,
        )
    };
    let valid = analyze(&original.clone()).unwrap();
    assert!(valid[0].runtime_totals.is_some());
    let mut admitted = Vec::new();
    for stream in [TelemetryStream::QueryRuntime, TelemetryStream::QueryWaits] {
        let mut rows = original.records().iter().enumerate().filter(|(_, r)| r.row().record.stream() == stream);
        let (_, first) = rows.next().unwrap();
        let (position, next) = rows.next().unwrap();
        assert_ne!(first.row_ordinal(), next.row_ordinal());
        let mut replay = original.clone();
        replay.rows[position] = crate::evidence::OriginalProjectionRecord::new(
            first.row(),
            next.row_ordinal(),
            first.native_payload_sha256().into(),
        );
        match analyze(&replay) {
            Ok(_) => admitted.push(stream),
            Err(error) => assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail),
        }
    }
    assert!(admitted.is_empty(), "counted duplicate native evidence in {admitted:?}");
}

#[tokio::test]
async fn borrowed_query_analysis_requires_the_original_scope_runtime_receipts_and_positions() {
    let (source, rows) = captures::orders_history();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        461,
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
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let roster = culprit_portable_roster::builtin_roster();
    let analyze = |input: &NativeProjection<'_>| {
        analyze_original_with_catalogs_in(
            input,
            capture.range_id(),
            &pipeline,
            &catalogs::CatalogContext::default(),
            &roster,
        )
    };
    let valid = || original.clone();
    assert!(analyze(&valid()).unwrap()[0].runtime_totals.is_some());
    let mut invalid = Vec::new();
    let mut refuse = |case, input: &NativeProjection<'_>| match analyze(input) {
        Ok(_) => invalid.push(case),
        Err(error) => {
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
        }
    };
    let mut input = valid();
    input.receipt.source_scope_id = digest(b"another database");
    assert!(input.receipt.is_valid());
    refuse("foreign scope", &input);

    let runtime: Vec<_> = original
        .records()
        .iter()
        .enumerate()
        .filter(|(_, row)| matches!(row.row().record, TelemetryRecord::QueryRuntime(_)))
        .collect();
    let (index, row) = runtime[0];
    let mut input = valid();
    input.rows[index] = crate::evidence::OriginalProjectionRecord::new(
        row.row(),
        runtime[1].1.row_ordinal(),
        row.native_payload_sha256().into(),
    );
    refuse("duplicate position", &input);
    input.rows[index] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"another payload"));
    refuse("wrong payload", &input);
    input.rows.remove(index);
    refuse("unreported omission", &input);

    let gaps = [EvidenceGap {
        stream: Some(TelemetryStream::QueryRuntime),
        batch_id: Some(row.batch_id().into()),
        row_ordinal: Some(row.row_ordinal() + 1),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    input.gaps = &gaps;
    let partial = analyze(&input).unwrap();
    assert!(partial[0].runtime_totals.is_none());
    assert!(partial[0].workload.is_none());
    assert!(invalid.is_empty(), "accepted invalid projections: {invalid:?}");
}

#[tokio::test]
async fn a_missing_operational_row_does_not_change_the_original_stream_or_population() {
    let (source, rows) = captures::backup_history();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        614,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let stream = TelemetryStream::OperationalSamples;
    let count = original.captured_rows(stream).unwrap();
    let name = &original.source().source;
    let (native, observations) = CapturedRows::<crate::Observation>::verified_observations(&original, name).unwrap();
    assert_eq!(native.state, SourceState::Partial);
    let point = original.records()[0].row().record.operational().unwrap();
    assert!(std::ptr::eq(observations[0], point));
    let retained = CapturedRows::<crate::Observation>::verified_receipts(&original).unwrap();
    let positions = CapturedRows::<crate::Observation>::verified_points(&original).unwrap();
    assert_eq!(positions[0].0, 0);
    assert!(std::ptr::eq(positions[0].1, point));
    assert_eq!(retained[0].0, original.reference(0).unwrap());
    assert!(std::ptr::eq(retained[0].1, point));
    assert!(CapturedRows::<crate::Observation>::verified_observations(&original, "unrelated").is_err());
    let mut partial = original.clone();
    let omitted = partial.rows.remove(0);
    let gaps = [EvidenceGap {
        stream: Some(stream),
        batch_id: Some(omitted.batch_id().into()),
        row_ordinal: Some(omitted.row_ordinal() + 1),
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }];
    partial.gaps = &gaps;
    let verify_range =
        culprit_evidence::original_projection::references::verified_range::<crate::evidence::NativeRange>;
    use culprit_evidence::original_projection::references::ReferenceIndex;
    verify_range(&partial).unwrap();
    let reference = &retained[0].0;
    assert!(ReferenceIndex::new(&[&partial]).resolve(reference).unwrap().is_none());
    assert!(ReferenceIndex::new(&[&original]).resolve(reference).unwrap().is_some());
    let mut inflated = original.clone();
    inflated.streams[0].1 += 1;
    assert!(ReferenceIndex::new(&[&inflated]).resolve(reference).is_err());
    assert!(ReferenceIndex::new(&[&inflated]).capture(original.original()).is_err());
    let verified = CapturedRows::<crate::Observation>::reconstruct(&partial).unwrap();
    let accepted = verified.as_read();
    assert!(!accepted.read_complete);
    assert_eq!(accepted.description.observation.snapshot().unwrap().records, count);
    assert_eq!(accepted.observations.len() + 1, count as usize);
    let (sparse, observations) = CapturedRows::<crate::Observation>::verified_observations(&partial, name).unwrap();
    assert_eq!(sparse.state, SourceState::Partial);
    assert!(sparse.reason.is_some());
    assert!(observations.is_empty());
    assert!(CapturedRows::<crate::Observation>::verified_receipts(&partial).unwrap().is_empty());
    assert!(CapturedRows::<crate::Observation>::verified_points(&partial).unwrap().is_empty());
    partial.receipt.source_scope_id = digest(b"foreign backup database");
    assert!(verify_range(&partial).is_err());
    assert!(CapturedRows::<crate::Observation>::verified_receipts(&partial).is_err());
    assert!(CapturedRows::<crate::Observation>::verified_points(&partial).is_err());
    assert!(CapturedRows::<crate::Observation>::verified_observations(&partial, name).is_err());
    partial.receipt = original.original().clone();
    let mut wrong = Vec::new();
    for (case, streams) in [
        ("larger", vec![(stream, count + 1)]),
        ("smaller", vec![(stream, count - 1)]),
        ("repeated", vec![(stream, count), (stream, count)]),
        ("unrelated", vec![(stream, count), (TelemetryStream::QueryRuntime, 0)]),
    ] {
        partial.streams = streams;
        if verify_range(&partial).is_ok()
            || CapturedRows::<crate::Observation>::reconstruct(&partial).is_ok()
            || CapturedRows::<crate::Observation>::verified_observations(&partial, name).is_ok()
            || CapturedRows::<crate::Observation>::verified_receipts(&partial).is_ok()
            || CapturedRows::<crate::Observation>::verified_points(&partial).is_ok()
        {
            wrong.push(case);
        }
    }
    assert!(wrong.is_empty(), "accepted changed stream declarations {wrong:?}");
}

#[tokio::test]
async fn an_operational_source_label_cannot_select_another_engines_storage_projection() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let mssql = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let analyze = |input: &NativeProjection<'_>, owner| {
        analyze_operational_original_in(input, &catalogs::CatalogContext::default(), &pipeline, &roster, owner)
    };
    let target = |engine, port| {
        let database = culprit_model::DatabaseIdentity::server(engine, "orders", "fixture.invalid", port, None);
        CollectionTarget::Database(database)
    };
    let (postgres_target, mssql_target) = (target(postgres.id(), 5432), target(mssql.id(), 1433));
    for (sequence, target, owner, name) in [
        (470, &postgres_target, postgres, "native-storage"),
        (471, &postgres_target, postgres, source_id::FILE_CAPACITY),
        (472, &mssql_target, mssql, source_id::FILE_CAPACITY),
    ] {
        let mut source = snapshot_source(target.clone(), "native-operation", SnapshotDataset::Operational, 0);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        snapshot.sources = vec![StateSourceCoverage::collected(name.into(), 0)];
        let capture = ReadOnlyFixture::capture_selected(
            source,
            vec![],
            sequence,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        let mut original = capture.verified_original().unwrap();
        let report = analyze(&original, owner).unwrap().report;
        assert_eq!(report.snapshot.server.engine, owner.id());
        // The same label brings SQL Server's storage projection only into SQL Server's own capture.
        let own_storage = owner.id() == mssql.id();
        assert_eq!(report.snapshot.source_outcome(source_id::FILE_CAPACITY).is_some(), own_storage);
        assert!(own_storage || own_report(&report.sections, DATABASE_PROPERTIES).is_none());

        let refused = DeliveryProblem::Integrity.error().detail;
        let other = if own_storage { postgres } else { mssql };
        assert_eq!(analyze(&original, other).err().unwrap().detail, refused);
        original.receipt.source_scope_id = digest(b"foreign scope");
        assert_eq!(analyze(&original, owner).err().unwrap().detail, refused);
    }
}

#[tokio::test]
async fn operational_analysis_requires_the_selected_native_scope_and_payload() {
    let (source, rows) = captures::backup_history();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        469,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let analyze = |input: &NativeProjection<'_>| {
        analyze_operational_original_in(
            input,
            &catalogs::CatalogContext::default(),
            &culprit_core::analysis::Pipeline::builtin(),
            &roster,
            owner,
        )
    };
    let mut input = original.clone();
    analyze(&input).unwrap();
    input.receipt.source_scope_id = digest(b"foreign backup database");
    assert_eq!(analyze(&input).err().unwrap().detail, DeliveryProblem::Integrity.error().detail);
    input.receipt = original.original().clone();
    let row = &original.records()[0];
    input.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"another backup"));
    assert!(CapturedRows::<crate::Observation>::verified_observations(&input, &original.source().source).is_err());
    assert_eq!(analyze(&input).err().unwrap().detail, DeliveryProblem::Integrity.error().detail);
}

#[tokio::test]
async fn borrowed_catalogs_require_the_issued_scope_and_payload_in_both_roles() {
    let (source, rows) = captures::orders_history();
    let catalog = column_catalog(source.target.clone(), "order_id", 464).await;
    let query =
        ReadOnlyFixture::capture_selected(source, rows, 465, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let query = query.verified_original().unwrap();
    let catalog = catalog.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let analyze = |input: &NativeProjection<'_>| {
        [
            catalogs::CatalogContext::from_catalog_primary_in(input, &[input], &roster),
            catalogs::CatalogContext::from_originals_in(&query, &[input], &roster),
        ]
    };
    let mut input = catalog.clone();
    for result in analyze(&input) {
        assert_eq!(result.unwrap().inputs(), [0]);
    }

    let mut accepted = Vec::new();
    let mut check = |case, input: &NativeProjection<'_>| {
        for (role, result) in ["primary", "companion"].into_iter().zip(analyze(input)) {
            match result {
                Ok(_) => accepted.push((role, case)),
                Err(error) => assert_eq!(
                    error.detail,
                    Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))
                ),
            }
        }
    };
    input.receipt.source_scope_id = digest(b"another database");
    check("foreign scope", &input);
    input.receipt = catalog.original().clone();
    let row = &catalog.records()[0];
    input.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"another column"));
    check("wrong payload", &input);
    assert!(accepted.is_empty(), "accepted invalid catalog receipts: {accepted:?}");
}

#[tokio::test]
async fn a_catalog_cannot_displace_a_valid_head_or_hide_behind_the_primary_with_a_substituted_receipt() {
    use culprit_model::derived_diagnosis::DerivedContextIssue;

    let (source, rows) = captures::orders_history();
    let left = column_catalog(source.target.clone(), "order_id", 479).await;
    let right = column_catalog(source.target.clone(), "customer_id", 480).await;
    let query =
        ReadOnlyFixture::capture_selected(source, rows, 481, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let query = query.verified_original().unwrap();
    let left = left.verified_original().unwrap();
    let right = right.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let mut candidate = right.clone();

    let tied = catalogs::CatalogContext::from_originals_in(&query, &[&left, &candidate], &roster).unwrap();
    assert!(tied.inputs().is_empty());
    assert_eq!(tied.issues(), [DerivedContextIssue::AmbiguousCatalog]);
    let standalone = catalogs::CatalogContext::from_catalog_primary_in(&left, &[&left, &candidate], &roster).unwrap();
    assert_eq!(standalone.inputs(), [0]);

    let row = &right.records()[0];
    candidate.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"unrelated column"));
    let refused = [
        catalogs::CatalogContext::from_originals_in(&query, &[&left, &candidate], &roster),
        catalogs::CatalogContext::from_originals_in(&query, &[&candidate, &left], &roster),
        catalogs::CatalogContext::from_catalog_primary_in(&left, &[&left, &candidate], &roster),
    ]
    .map(|result| result.err().and_then(|error| error.detail));
    assert_eq!(refused, std::array::from_fn(|_| DeliveryProblem::Integrity.error().detail));
}

async fn settings_interval(target: CollectionTarget, hour: u8, sequence: u64) -> EvidenceCapture {
    settings_capture(target, hour, sequence, captures::settings()).await
}

async fn settings_capture(
    target: CollectionTarget,
    hour: u8,
    sequence: u64,
    (mut source, rows): (CollectionDescription, Vec<TelemetryRecord>),
) -> EvidenceCapture {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    source.target = target.clone();
    execution.target = target;
    let from = format!("2020-01-01T{hour:02}:00:00Z");
    snapshot.observed_from = from.clone();
    snapshot.observed_until = format!("2020-01-01T{hour:02}:00:01Z");
    execution.observed_from.clone_from(&snapshot.observed_from);
    execution.observed_until.clone_from(&snapshot.observed_until);
    ReadOnlyFixture::capture_selected(source, rows, sequence, &from, &[EvidenceFamily::SettingObservations]).await
}

#[tokio::test]
async fn a_matching_catalog_total_does_not_establish_the_declared_source_populations() {
    let (source, rows) = captures::settings();
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        481,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let mut input = original.clone();
    assert!(complete_catalog(&input));
    // Settings, tables and SQL texts are only compared with, or taken from, a capture that has all of them.
    let mut cut = input.source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut cut.observation else { panic!("snapshot") };
    snapshot.sources[0] =
        snapshot.sources[0].clone().with_part(Some(culprit_model::coverage::SourcePart::FirstRows { of: None }));
    assert!(snapshot.is_valid());
    input.source = &cut;
    assert!(!complete_catalog(&input));
    let mut source = original.source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("snapshot") };
    let [owner] = snapshot.sources.as_mut_slice() else { panic!("one declared settings source") };
    assert_eq!(owner.records, 1);
    // Keep every captured row and the valid aggregate. Only the source credited with that row changes.
    *owner = StateSourceCoverage::collected(owner.source.clone(), 0);
    snapshot.sources.push(StateSourceCoverage::collected("other_settings".into(), 1));
    assert!(snapshot.is_valid());
    input.source = &source;
    assert!(!complete_catalog(&input));
}

#[tokio::test]
async fn settings_decline_ties_at_either_selected_endpoint_but_preserve_earlier_context_positions() {
    use crate::retained_synthesis::checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
    use culprit_evidence::original_projection::SelectedOriginals;
    use culprit_model::derived_diagnosis::DerivedContextIssue;
    use culprit_protocol::{SynthesisProjection, derived_diagnosis::DerivedChangeEvaluation};

    let (source, rows) = captures::orders_history();
    let older = settings_interval(source.target.clone(), 9, 469).await;
    let before = settings_interval(source.target.clone(), 10, 470).await;
    let after = settings_interval(source.target.clone(), 11, 471).await;
    let target = source.target.clone();
    let query =
        ReadOnlyFixture::capture_selected(source, rows, 472, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let older = older.verified_original().unwrap();
    let before = before.verified_original().unwrap();
    let after = after.verified_original().unwrap();
    let query = query.verified_original().unwrap();
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let analyzer = ChecksSynthesizer::new(pipeline, BUILTIN_RULES_VERSION).unwrap();
    let roster = culprit_portable_roster::builtin_roster();

    for hour in [9, 10, 11] {
        let duplicate = settings_interval(target.clone(), hour, 473).await;
        let duplicate = duplicate.verified_original().unwrap();
        let inputs: [&NativeProjection<'_>; 5] = [&query, &after, &older, &duplicate, &before];
        let plan = analyzer.prepare(SelectedOriginals::check(&inputs).unwrap(), &roster, Default::default()).unwrap();
        let changes = plan.change_evaluations().unwrap();
        if hour == 9 {
            let [
                DerivedChangeEvaluation::Settings {
                    previous_input: 4,
                    current_input: 1,
                    observed_after,
                    observed_until,
                },
            ] = changes.as_slice()
            else {
                panic!("an older tie cannot change the measured pair: {changes:?}")
            };
            assert_eq!(observed_after, "2020-01-01T10:00:00.000000000Z");
            assert_eq!(observed_until, "2020-01-01T11:00:01.000000000Z");
        } else {
            assert!(changes.is_empty());
            assert!(plan.context_issues().contains(&DerivedContextIssue::AmbiguousCatalog));
        }
    }
}

#[tokio::test]
async fn session_settings_cannot_grant_catalog_coverage_or_an_interval_across_captures() {
    use crate::retained_synthesis::checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
    use culprit_evidence::original_projection::SelectedOriginals;
    use culprit_model::{MeasurementScope, derived_diagnosis::DerivedContextIssue};
    use culprit_protocol::{SynthesisProjection, settings::SettingNature};

    let (source, rows) = captures::orders_history();
    let target = source.target.clone();
    let query =
        ReadOnlyFixture::capture_selected(source, rows, 485, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let query = query.verified_original().unwrap();
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let analyzer = ChecksSynthesizer::new(pipeline.clone(), BUILTIN_RULES_VERSION).unwrap();
    let roster = culprit_portable_roster::builtin_roster();

    // What the configuration gave to a session is no advice about the others, but it changes with the configuration. What
    // the session chose itself is neither.
    for (scope, nature, is_compared) in [
        (MeasurementScope::Server, SettingNature::Configuration, true),
        (MeasurementScope::Session, SettingNature::Configuration, true),
        (MeasurementScope::Session, SettingNature::State, false),
    ] {
        let work_mem = |value: &str| {
            let (source, mut rows) = captures::settings();
            let [TelemetryRecord::Setting(setting)] = rows.as_mut_slice() else { panic!("one native setting") };
            setting.name = "work_mem".into();
            setting.scope = scope;
            setting.nature = nature;
            setting.value_in_use = Some(value.into());
            setting.default_value = Some("4096".into());
            setting.unit = Some("kB".into());
            setting.native_context = Some("user".into());
            if nature == SettingNature::State {
                setting.native_source = None;
            }
            (source, rows)
        };
        let before = settings_capture(target.clone(), 10, 486, work_mem("4096")).await;
        let after = settings_capture(target.clone(), 11, 487, work_mem("8192")).await;
        let before = before.verified_original().unwrap();
        let after = after.verified_original().unwrap();
        let inputs: [&NativeProjection<'_>; 3] = [&query, &before, &after];
        let context = catalogs::CatalogContext::from_originals_in(&query, &inputs, &roster).unwrap();
        let plan = analyzer.prepare(SelectedOriginals::check(&inputs).unwrap(), &roster, Default::default()).unwrap();
        let changes = plan.change_evaluations().unwrap();
        let retained = settings::analyze_settings_original_in(&after, pipeline.as_ref(), &roster).unwrap();
        let snapshot = &retained.report.snapshot;
        let observations = &culprit_postgres_knowledge::facts::scan::settings(snapshot).unwrap().observations;
        assert_eq!(observations[0].scope, scope);
        assert_eq!(observations[0].value_in_use.as_deref(), Some("8192"));
        let server = scope == MeasurementScope::Server;
        assert_eq!(snapshot.setting("work_mem").is_some(), server);
        let expected = (server, usize::from(is_compared));
        assert_eq!((context.settings_complete(), changes.len()), expected, "{scope:?}, {nature:?}");
        assert_eq!(context.issues().contains(&DerivedContextIssue::PartialCatalog), !server);
        if !is_compared {
            assert!(plan.context_issues().contains(&DerivedContextIssue::PartialCatalog));
        }
    }
}

#[tokio::test]
async fn a_settings_primary_requires_its_receipt_even_if_a_tie_withholds_the_comparison() {
    use crate::retained_synthesis::checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
    use culprit_evidence::original_projection::SelectedOriginals;
    use culprit_model::derived_diagnosis::DerivedContextIssue;
    use culprit_protocol::SynthesisProjection;

    let (source, _) = captures::orders_history();
    let first = settings_interval(source.target.clone(), 10, 482).await;
    let second = settings_interval(source.target.clone(), 10, 483).await;
    let latest = settings_interval(source.target, 11, 484).await;
    let first = first.verified_original().unwrap();
    let second = second.verified_original().unwrap();
    let latest = latest.verified_original().unwrap();
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let analyzer = ChecksSynthesizer::new(pipeline, BUILTIN_RULES_VERSION).unwrap();
    let roster = culprit_portable_roster::builtin_roster();

    let mut primary = latest.clone();
    let inputs: [&NativeProjection<'_>; 3] = [&primary, &first, &second];
    let plan = analyzer.prepare(SelectedOriginals::check(&inputs).unwrap(), &roster, Default::default()).unwrap();
    assert!(plan.change_evaluations().unwrap().is_empty());
    assert!(plan.context_issues().contains(&DerivedContextIssue::AmbiguousCatalog));
    drop(plan);

    let row = &latest.records()[0];
    primary.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"unrelated settings"));
    let inputs: [&NativeProjection<'_>; 3] = [&primary, &first, &second];
    let rejected = analyzer.prepare(SelectedOriginals::check(&inputs).unwrap(), &roster, Default::default());
    assert_eq!(rejected.err().and_then(|error| error.detail), DeliveryProblem::Integrity.error().detail);
}

#[tokio::test]
async fn borrowed_settings_require_receipts_for_direct_analysis_and_both_comparison_endpoints() {
    use crate::retained_synthesis::checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
    use culprit_evidence::original_projection::SelectedOriginals;
    use culprit_protocol::{SynthesisProjection, derived_diagnosis::DerivedChangeEvaluation};

    let (source, rows) = captures::orders_history();
    let before = settings_interval(source.target.clone(), 10, 470).await;
    let after = settings_interval(source.target.clone(), 11, 471).await;
    let query =
        ReadOnlyFixture::capture_selected(source, rows, 472, "2020-01-01T12:00:00Z", &[EvidenceFamily::QueryRuntime])
            .await;
    let before = before.verified_original().unwrap();
    let after = after.verified_original().unwrap();
    let query = query.verified_original().unwrap();
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let analyzer = ChecksSynthesizer::new(pipeline.clone(), BUILTIN_RULES_VERSION).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let analyze = |input: &NativeProjection<'_>, baseline: bool| {
        // The head is already checked by the catalog projection. The older member and
        // a primary settings capture are selected independently by change evaluation.
        let pair: [&NativeProjection<'_>; 2] = [input, &before];
        let trio: [&NativeProjection<'_>; 3] = [&query, &after, input];
        let inputs = if baseline { trio.as_slice() } else { pair.as_slice() };
        let changes = SelectedOriginals::check(inputs)
            .and_then(|selection| analyzer.prepare(selection, &roster, Default::default()))
            .and_then(|plan| plan.change_evaluations());
        let direct = settings::analyze_settings_original_in(input, pipeline.as_ref(), &roster);
        (direct, changes)
    };
    let mut accepted = Vec::new();
    for (proof, baseline, positions) in [(&before, true, (2, 1)), (&after, false, (1, 0))] {
        let mut input = proof.clone();
        let (direct, changes) = analyze(&input, baseline);
        direct.unwrap();
        let changes = changes.unwrap();
        let [DerivedChangeEvaluation::Settings { previous_input, current_input, .. }] = changes.as_slice() else {
            panic!("expected a settings comparison")
        };
        assert_eq!((*previous_input, *current_input), positions);
        let mut reject = |cause, input: &NativeProjection<'_>| {
            let (direct, changes) = analyze(input, baseline);
            for (role, error) in [("direct", direct.err()), ("comparison", changes.err())] {
                match error {
                    None => accepted.push((cause, role, positions)),
                    Some(error) => assert_eq!(
                        error.detail,
                        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))
                    ),
                }
            }
        };
        input.receipt.source_scope_id = digest(b"a different settings scope");
        reject("foreign scope", &input);
        input.receipt = proof.original().clone();
        let row = &proof.records()[0];
        input.rows[0] = crate::evidence::OriginalProjectionRecord::new(
            row.row(),
            row.row_ordinal(),
            digest(b"a different configuration"),
        );
        reject("wrong payload", &input);
    }
    assert!(accepted.is_empty(), "accepted invalid settings receipts: {accepted:?}");
}

#[tokio::test]
async fn standalone_catalog_checks_the_dataset_and_ignores_non_catalog_context_before_admission() {
    let (activity, rows) = captures::activity();
    assert_eq!(activity.target.engine(), culprit_portable_roster::engine_ids::MSSQL);
    let activity = ReadOnlyFixture::capture_selected(
        activity,
        rows,
        420,
        "2020-01-01T09:00:00Z",
        &[EvidenceFamily::ActivityObservations],
    )
    .await;
    let activity = activity.verified_original().unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let Err(saved) = catalogs::CatalogContext::from_catalog_primary_in(
        &activity,
        &[&activity],
        &culprit_portable_roster::builtin_roster(),
    ) else {
        panic!("activity is not a catalog");
    };
    let Err(scoped) = catalogs::CatalogContext::from_catalog_primary_in(&activity, &[&activity], &excluded) else {
        panic!("activity is not a catalog");
    };
    assert_eq!(serde_json::to_vec(&scoped).unwrap(), serde_json::to_vec(&saved).unwrap());

    let mut pg = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "orders",
        "orders.example.test",
        5432,
        None,
    );
    pg.incarnation = Some("orders".into());
    let columns = column_catalog(pg.into(), "name", 421).await;
    let columns = columns.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    // A non-catalog body must not enter the catalog admission walk, even when
    // its source is excluded and its first receipt is unusable.
    let mut unrelated = activity.clone();
    let row = &activity.records()[0];
    unrelated.rows[0] =
        crate::evidence::OriginalProjectionRecord::new(row.row(), row.row_ordinal(), digest(b"unrelated activity row"));
    assert!(unrelated.reference(0).is_err());
    let context =
        catalogs::CatalogContext::from_catalog_primary_in(&columns, &[&columns, &unrelated], &roster).unwrap();
    assert_eq!(context.inputs(), [0]);
    assert_eq!(context.projected_datasets(), [SnapshotDataset::Columns]);
}

#[tokio::test]
async fn scoped_catalog_admits_and_qualifies_its_authenticated_native_rows() {
    let (source, rows) = captures::check_constraints();
    let mut pg = source.clone();
    pg.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "orders",
        "orders.example.test",
        5432,
        None,
    )
    .into();
    pg.partition = SourcePartition::Target;
    let foreign = ReadOnlyFixture::capture_selected_for_foreign_owner_refusal(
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
    let matching = ReadOnlyFixture::capture_selected(
        source,
        rows,
        432,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let foreign = foreign.verified_original().unwrap();
    let matching = matching.verified_original().unwrap();
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &narrow) else {
        panic!("the header cannot admit a foreign constraint row");
    };
    let restricted_error = serde_json::to_value(error).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &full) else {
        panic!("an admitted engine's constraint still cannot belong to another engine's original");
    };
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [&full, &narrow] {
        let owner = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let error = analyze_catalog_originals_in(&foreign, &[&foreign], &pipeline, roster, owner)
            .err()
            .expect("catalog analysis must validate the original before running checks");
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let row = matching.records()[0].row();
    let refused =
        <TelemetryRecord as culprit_protocol::CaptureExport>::export(&wrong_dataset, &row.capture, row.record.clone())
            .unwrap_err();
    assert_eq!(refused.diagnostic().unwrap().locator_in_test(), Some("telemetry.replay.catalog_dataset_matches"));

    // A current writer cannot seal that mismatch. Reopen the real rows under the
    // substituted header and its own scope so a stale scope cannot mask the error.
    let mut substituted = matching.clone();
    substituted.source = &wrong_dataset;
    substituted.receipt.source_scope_id = wrong_dataset.captured_range().unwrap().scope_id;
    for roster in [&full, &narrow] {
        let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&substituted, &[&substituted], roster)
        else {
            panic!("a constraint row cannot qualify a trigger catalog");
        };
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &narrow) else {
        panic!("the valid SQL Server catalog must still be admitted");
    };
    assert_owner_refusal(error, &narrow, culprit_portable_roster::engine_ids::MSSQL);
    let context = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &full).unwrap();
    assert_eq!(context.projected_datasets(), [SnapshotDataset::CheckConstraints]);
}

#[tokio::test]
async fn standalone_catalog_rejects_a_mismatched_primary_slot_before_admission() {
    let mut pg = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "orders",
        "orders.example.test",
        5432,
        None,
    );
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.clone().into(), "name", 437).await;
    let substituted = column_catalog(pg.into(), "name", 438).await;
    let primary = primary.verified_original().unwrap();
    let substituted = substituted.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let expected = serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap();
    for roster in
        [&full, &culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()]
    {
        let error = catalogs::CatalogContext::from_catalog_primary_in(&primary, &[&substituted], roster).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
        let error = analyze_catalog_originals_in(&primary, &[&substituted], &pipeline, roster, owner).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }
}

#[tokio::test]
async fn standalone_catalog_requires_companion_ownership_before_reporting_qualification() {
    let mut pg = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "orders",
        "orders.example.test",
        5432,
        None,
    );
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.into(), "name", 430).await;
    let companion = foreign_column_catalog().await;
    let primary = primary.verified_original().unwrap();
    let companion = companion.verified_original().unwrap();
    let originals: [&NativeProjection<'_>; 2] = [&primary, &companion];
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();

    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &narrow) else {
        panic!("the excluded companion affected qualification");
    };
    assert_owner_refusal(error, &narrow, culprit_portable_roster::engine_ids::MSSQL);
    let Err(error) = analyze_catalog_originals_in(&primary, &originals, &pipeline, &narrow, owner) else {
        panic!("the excluded companion affected the catalog report");
    };
    assert_owner_refusal(error, &narrow, culprit_portable_roster::engine_ids::MSSQL);

    let context = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &full).unwrap();
    let analysis = analyze_catalog_originals_in(&primary, &originals, &pipeline, &full, owner).unwrap();
    assert_eq!(context.issues(), [culprit_model::derived_diagnosis::DerivedContextIssue::UnqualifiedCatalogScope]);
    assert_eq!(analysis.issues, context.issues());
    assert_eq!(context.inputs(), [0]);
}

/// The engine's own read of a capture starts after the host has let in its owner and the catalog beside it.
#[tokio::test]
async fn a_saved_read_needs_its_owner_and_a_catalog_of_the_same_database() {
    let full = culprit_portable_roster::builtin_roster();
    let engine = culprit_portable_roster::engine_ids::POSTGRES;
    let owner = full.require(&engine).unwrap();
    let target = CollectionTarget::Database(culprit_model::identity::DatabaseIdentity::server(
        engine.clone(),
        "orders",
        "fixture.invalid",
        5432,
        None,
    ));
    let source = snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0);
    let at = "2020-01-01T12:00:00Z";
    let capture =
        ReadOnlyFixture::capture_selected(source, vec![], 500, at, &[EvidenceFamily::OperationalSamples]).await;
    let original = capture.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let analyze = |catalogs: &catalogs::CatalogContext, roster: &culprit_model::Roster| {
        analyze_operational_original_in(&original, catalogs, &pipeline, roster, owner)
    };
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert!(analyze(&catalogs::CatalogContext::default(), &excluded).is_err());

    let different =
        snapshot_source(original.source().target.clone(), "different-source", SnapshotDataset::Operational, 0);
    let unrelated =
        ReadOnlyFixture::capture_selected(different, vec![], 501, at, &[EvidenceFamily::OperationalSamples]).await;
    let unrelated = unrelated.verified_original().unwrap();
    let access = RetainedAccess::resolve(&full, owner.id()).unwrap();
    let other_catalog = catalogs::CatalogContext::from_originals_with(&unrelated, &[&unrelated], access).unwrap();
    assert!(analyze(&other_catalog, &full).is_err());

    let report = analyze(&catalogs::CatalogContext::default(), &full).unwrap();
    assert_eq!(report.report.snapshot.server.engine, owner.id());
    assert!(report.report.snapshot.workload.is_none());
}
