use crate::SnapshotDraft as Snapshot;
use crate::telemetry::{
    CachedRuntimeRead, CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation,
    StateSnapshotDescription,
};
use culprit_check_kit::{
    own_reports::{Refused, ReportContext},
    preparation::ordered,
};
use culprit_model::{
    CaptureIdentity, Counter, SourceContinuity, StateSourceCoverage, coverage::SourceState, engine_access::EngineAccess,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    own_reports::{MssqlReport, MssqlReportKind},
    plan_cache::runtime::{
        CachedCounterDistribution, CachedRuntimeMetric, CachedStatementContext, CachedStatementRuntime,
        read::{CachedRuntimeReadOrigin, cached_statement_read_id},
        spills_report::CompletedSpillReport,
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    read_sources::query_store::PLAN_CACHE,
};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::CollectionTarget;

fn runtime_read(spilled: u64) -> CachedRuntimeRead {
    let mut context = crate::telemetry::read_context();
    let runtime = CachedStatementRuntime {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2020-01-01T11:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: culprit_model::workload::StatementOrigin::Unknown,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        query_plan_hash: None,
        executions: Some(Counter::new(17)),
        counters: CachedRuntimeMetric::ALL
            .into_iter()
            .map(|metric| {
                (
                    metric,
                    CachedCounterDistribution {
                        total: Counter::new(spilled),
                        last: Counter::new(3),
                        minimum: Counter::new(0),
                        maximum: Counter::new(4),
                    },
                )
            })
            .collect(),
        last_execution_without_offset: Some("2020-01-01T11:30:00.003".into()),
        reset: culprit_model::time::ResetMarker::Unknown,
    };
    context.database_writable = None;
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: "logical-cache-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed(PLAN_CACHE.id.into(), 1, true)],
        }),
    };
    CachedRuntimeRead {
        origin: CachedRuntimeReadOrigin::NativeRead {
            read_id: cached_statement_read_id(&CaptureIdentity { observation_id: "1".repeat(32), revision: None })
                .unwrap(),
        },
        read_complete: true,
        statements: Default::default(),
        description,
        observations: vec![crate::Observation::sample(
            PLAN_CACHE.id,
            runtime.context.identity.row_name().unwrap().into_text(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedRuntime(Box::new(runtime)),
            )),
        )],
    }
}

fn explain_snapshot(scan: &Snapshot) -> std::result::Result<Option<CompletedSpillReport>, Refused> {
    let context = ReportContext {
        server: &scan.server,
        identity: scan.identity.as_ref(),
        taken_at: &scan.taken_at,
        sources: &scan.sources,
        access: EngineAccess::admitted(crate::telemetry::fixture::fixture_engine(culprit_mssql::ID)),
    };
    let is_asked = |report: &crate::EngineReport| {
        report.kind() == crate::EngineReportKind::Mssql(MssqlReportKind::CompletedSpills)
    };
    let explained = ordered(crate::EngineReport::scanned(&culprit_mssql::ID))
        .unwrap()
        .iter()
        .map(|explain| explain(&context, scan))
        .find(|explained| {
            explained.report.as_ref().is_some_and(is_asked)
                || explained.refused.iter().any(|refused| refused.source == CACHED_RUNTIME_READ_SOURCE)
        });
    let Some(mut explained) = explained else { return Ok(None) };
    if let Some(refused) = explained.refused.pop() {
        return Err(refused);
    }
    Ok(explained.report.map(|report| match report {
        crate::EngineReport::Mssql(MssqlReport::CompletedSpills(report)) => *report,
        _ => panic!("expected completed spills report"),
    }))
}

fn snapshot() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut read = runtime_read(9_007_199_254_740_993);
    read.description.target = snapshot.database_identity().into();
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, Some(Box::new(read))).unwrap();
    snapshot
}

/// The section as Core's preparation makes it, together with what it says about the read.
fn section_of(snapshot: &mut Snapshot) -> Option<CompletedSpillReport> {
    let access = crate::analysis::test_engine_access(snapshot);
    let sections = crate::analysis::pipeline::operational_reports::explain(snapshot, access).unwrap();
    crate::test_support::completed_spills(&sections).cloned()
}

#[test]
fn pipeline_explains_exact_entries_without_replacing_or_lending_the_aggregate_population() {
    let original = snapshot();
    let aggregate = serde_json::to_value(&original.workload).unwrap();
    let expected = explain_snapshot(&original).unwrap().unwrap();
    let report = {
        let snapshot = original;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let explained = crate::test_support::completed_spills(&report.sections).unwrap();
    assert_eq!(explained.entries[0].identity, expected.entries[0].identity);
    assert_eq!(
        serde_json::to_value(&explained.entries[0].metrics).unwrap(),
        serde_json::to_value(&expected.entries[0].metrics).unwrap()
    );
    assert_eq!(serde_json::to_value(&report.evidence.as_ref().unwrap().input.workload).unwrap(), aggregate);
    assert!(culprit_mssql::facts::scan::cached_runtime(&report.snapshot).is_some());
}

#[test]
fn ordinary_aggregate_snapshots_do_not_manufacture_entry_evidence() {
    let mut snapshot = snapshot();
    culprit_mssql::facts::scan::set_cached_runtime(&mut snapshot, None).unwrap();
    assert!(explain_snapshot(&snapshot).unwrap().is_none());
    let no_spills = {
        let snapshot = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(crate::test_support::completed_spills(&no_spills.sections).is_none());
}

#[test]
fn known_foreign_namespaces_are_withheld_while_unknown_scan_identity_remains_explicit() {
    for change in ["engine", "database", "endpoint", "incarnation"] {
        let mut snapshot = snapshot();
        let read = culprit_mssql::facts::scan::cached_runtime_mut(&mut snapshot).unwrap();
        let CollectionTarget::Database(database) = &mut read.description.target else { panic!() };
        match change {
            "engine" => database.engine = culprit_portable_roster::engine_ids::POSTGRES,
            "database" => database.database = "another-database".into(),
            "endpoint" => {
                database.incarnation = None;
                database.location = culprit_model::identity::DatabaseLocation::Server {
                    host: "foreign-cache.invalid".into(),
                    port: 1433,
                    instance: None,
                };
                snapshot.identity.as_mut().unwrap().incarnation = None;
            }
            "incarnation" => {
                database.incarnation = Some("another-native-incarnation".into());
                snapshot.identity.as_mut().unwrap().incarnation = Some("original-native-incarnation".into());
            }
            _ => unreachable!(),
        }
        assert!(explain_snapshot(&snapshot).is_err(), "{change}");
        assert!(section_of(&mut snapshot).is_none());
        assert!(
            snapshot
                .sources
                .iter()
                .any(|source| source.source == CACHED_RUNTIME_READ_SOURCE && source.state == SourceState::Unavailable)
        );
    }
    let mut snapshot = snapshot();
    snapshot.identity = None;
    let explained = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(explained.limitations.contains(&culprit_model::t!("view.observations.limit.namespace")));
    assert_eq!(explained.entries.len(), 1);
}

#[test]
fn a_partial_body_preserves_original_native_scope_and_never_disappears_into_an_empty_healthy_report() {
    let mut snapshot = snapshot();
    let read = culprit_mssql::facts::scan::cached_runtime_mut(&mut snapshot).unwrap();
    read.observations.clear();
    read.read_complete = false;
    let report = section_of(&mut snapshot).unwrap();
    assert_eq!((report.native_rows, report.observed_rows), (1, 0));
    assert!(!report.read_complete);
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert!(report.entries.is_empty());
    assert!(
        culprit_mssql::facts::scan::cached_runtime(&snapshot)
            .unwrap()
            .description
            .observation
            .snapshot()
            .unwrap()
            .sources[0]
            .complete_scope
    );
}
