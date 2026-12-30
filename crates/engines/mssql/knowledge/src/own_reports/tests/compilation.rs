//! Query Store compilation reads keep their own clocks and physical origins.
use super::{
    super::{MssqlReport, query_compilation},
    context, granted_policy, redacted_policy,
};
use crate::dataset::MssqlDataset;
use crate::{
    query_store::{
        compilation::{MssqlQueryCompilation, capture::CompilationSnapshot},
        reads::{compilation::CompilationLayout, fixture::compilation_row},
    },
    read_sources::query_store::QUERY_COMPILATION,
    replica,
    row::{Val, replace},
    test_support::{
        engine,
        saved::{Fact, Row, Source, admitted, capture, compared_with, scan::Scan},
    },
};
use culprit_check_kit::own_reports::ReportContext;
use culprit_model::{
    EngineAccess, MeasurementScope, NativeIdentity, Result, ScanReference, ServerInfo, SharedResourceIdentity,
    SharedResourceKind, SourceId, SourceOutcome, SourceState,
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::reports::compilation::QueryStoreDefinitionNamespace;
use culprit_protocol::{
    CollectionTarget, QueryIdGeneration, SourcePartition,
    captured_snapshot::{CapturedReadRef, CapturedSource, history::definitions::QueryDefinitionEvidence},
    own_scan::ScanFacts,
    saved_report::SavedRows,
};
use serde_json::{Value, json};

fn inventory(at: &str, queries: u32) -> Source {
    let mut native = context();
    let CollectionTarget::Database(database) = &mut native.target else { unreachable!() };
    database.incarnation = Some("native-db".into());
    native.observed_from = at.into();
    native.observed_until = at.into();
    Source::new(native, MssqlDataset::QueryCompilation, QUERY_COMPILATION.id, queries)
}

fn statement(id: u32, query_ids: &QueryIdGeneration) -> MssqlQueryCompilation {
    let native = replace(&compilation_row(), &[("query_id", Val::Int(id.into()))]);
    let mut query = CompilationLayout::Heaviest.decode(&native, query_ids).unwrap();
    query.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    query
}

fn statements(read: &Source) -> Vec<Row> {
    let row =
        |query: MssqlQueryCompilation| read.row(query.key().unwrap(), Fact::MssqlQueryCompilation(Box::new(query)));
    (1..=read.snapshot.records).map(|id| row(statement(id, &QueryIdGeneration::InTarget))).collect()
}

#[test]
fn an_empty_inventory_has_its_own_state_even_when_the_source_reports_totals() {
    let source = inventory("2020-01-01T08:00:00Z", 0);
    let mut scan = Scan::new(&source.context.target);
    let snapshot = CompilationSnapshot {
        source: source.name.clone(),
        context: Some(source.context.clone()),
        observed_from: source.context.observed_from.clone(),
        observed_until: source.context.observed_until.clone(),
        observations: vec![],
    };
    scan.add(&source.name, MeasurementScope::Database, Fact::QueryCompilation(Box::new(snapshot)));
    let server = ServerInfo {
        engine: crate::ID,
        product: "SQL Server".into(),
        version: "16".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "orders".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: true,
        capabilities: vec![],
        missing: vec![],
    };
    for (state, expected) in
        [(SourceState::Collected, SourceState::Empty), (SourceState::Partial, SourceState::Partial)]
    {
        let sources = [SourceOutcome { source: SourceId::parse(QUERY_COMPILATION.id).unwrap(), state, reason: None }];
        let context = ReportContext {
            server: &server,
            identity: source.context.target.database(),
            taken_at: &source.context.observed_until,
            sources: &sources,
            access: EngineAccess::admitted(engine()),
        };
        let explained = query_compilation::scanned(&context, &scan);
        let Some(MssqlReport::QueryCompilation(report)) = explained.report else { panic!("missing empty inventory") };
        assert_eq!(report.source_state, Some(expected));
        assert!(report.entries.is_empty());
    }
}

#[test]
fn comparison_rejects_reuse_or_corruption_of_either_inventory() {
    let previous = inventory("2020-01-01T07:00:00Z", 1);
    let current = inventory("2020-01-01T08:00:00Z", 1);
    let rows = statements(&current);
    let (then, now) = (capture("then"), capture("now"));
    let before = previous.read(&then, &rows);
    let after = current.read(&now, &rows);
    let repeated = query_compilation::saved(&after, &compared_with(after.clone())).err().unwrap();
    assert_eq!(repeated.detail, DeliveryProblem::InvalidContract.error().detail);
    for baseline in [false, true] {
        let original = if baseline { &before } else { &after };
        let mut scoped = original.clone();
        scoped.scope = Some(&Fact::ReadableSecondaryRecoveryScope);
        let mut execution = original.clone();
        execution.execution = Some(&current.context);
        let mut invalid_time = original.clone();
        invalid_time.context.observed_until.clear();
        for damaged in [scoped, execution, invalid_time] {
            let failure = if baseline {
                query_compilation::saved(&after, &compared_with(damaged))
            } else {
                query_compilation::saved(&damaged, &compared_with(before.clone()))
            };
            assert_eq!(failure.err().unwrap().detail, DeliveryProblem::Integrity.error().detail);
        }
    }
}

#[test]
fn a_published_comparison_limits_both_lists_and_observes_scan_disclosure() {
    let previous = inventory("2020-01-01T07:00:00Z", 6);
    let current = inventory("2020-01-01T08:00:00Z", 6);
    let rows = statements(&current);
    let (then, now) = (capture("then"), capture("now"));
    let compared = compared_with(previous.read(&then, &rows));
    let MssqlReport::QueryCompilation(mut report) =
        query_compilation::saved(&current.read(&now, &rows), &compared).unwrap()
    else {
        panic!()
    };
    let unbound = culprit_model::t!("evidence.cli.compilation.statement_unavailable");
    assert!(report.entries.iter().all(|entry| entry.statement.as_ref().is_some_and(|s| s.unavailable.is_some())));
    assert!(query_compilation::text(&report).contains(&unbound));
    let change = report.comparison.as_mut().unwrap();
    change.baseline = Some(ScanReference {
        id: Some("password=private".into()),
        ..ScanReference::dated(&previous.context.observed_until)
    });
    let public = query_compilation::try_shown(&report, redacted_policy()).unwrap();
    for list in [&public, &public["comparison"]] {
        assert_eq!(list["entries_retained"], 6);
        assert_eq!(list["entries"].as_array().unwrap().len(), 5);
    }
    assert!(!public.to_string().contains("private"));
    let local = query_compilation::try_shown(&report, granted_policy()).unwrap();
    assert_eq!(local["comparison"]["baseline"]["id"], "password=private");
}

/// All copies of a database have the same Query Store, so its history and an earlier read can be from another one.
#[test]
fn what_a_copy_read_belongs_to_the_query_store_of_its_database() {
    let previous = inventory("2020-01-01T07:00:00Z", 1);
    let definitions = Source::query_definitions(inventory("2020-01-01T08:00:00Z", 1).context);
    let (then, now, texts) = (capture("then"), capture("now"), capture("definitions"));
    let streams = vec![definitions.snapshot_population().unwrap()];
    let texts = CapturedReadRef::new(&definitions, texts.capture, texts.manifest_sha256, streams).unwrap();
    let read_by = |kind, name: &str, epoch: Option<&str>| {
        let mut current = inventory("2020-01-01T08:00:00Z", 1);
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind,
            namespace: NativeIdentity::new("native-db").qualified("kind", replica::LOGICAL_DATABASE),
            native: NativeIdentity::new(name).qualified("kind", replica::DATABASE_COMPUTE),
        };
        current.context.partition =
            SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) };
        let rows = statements(&current);
        let mut beside = compared_with(previous.read(&then, &rows));
        let selected_rows = 0;
        beside.query_definitions = Some(QueryDefinitionEvidence {
            source: &definitions,
            read: &texts,
            rows: &[],
            selected_rows,
            read_complete: true,
        });
        query_compilation::saved(&current.read(&now, &rows), &beside)
    };
    use SharedResourceKind::{Instance, Node, Pool};
    for (kind, name, epoch) in [
        (Node, "READ_ONLY", Some("start")),
        (Node, "READ_ONLY", None),
        (Node, "READ_WRITE", Some("start")),
        (Instance, "a server of one's own", Some("start")),
        (Instance, "a server of one's own", None),
    ] {
        let MssqlReport::QueryCompilation(report) = read_by(kind, name, epoch).unwrap() else { panic!("{name}") };
        assert_eq!(report.definition_read.unwrap().namespace, QueryStoreDefinitionNamespace::Matched, "{name}");
        assert_eq!(report.comparison.unwrap().issues, [], "{name}");
    }
    assert!(read_by(Node, "another copy", Some("start")).is_err(), "no copy of this database has such a name");
    assert!(read_by(Pool, "READ_ONLY", Some("start")).is_err(), "a pool has no Query Store");
}

#[test]
fn a_definition_stream_must_be_separate_from_both_counter_captures() {
    let previous = inventory("2020-01-01T07:00:00Z", 1);
    let current = inventory("2020-01-01T08:00:00Z", 1);
    let rows = statements(&current);
    let (then, now) = (capture("then"), capture("now"));
    let before = previous.read(&then, &rows);
    let after = current.read(&now, &rows);
    let definitions = Source::query_definitions(current.context.clone());
    for id in [capture("definitions"), then.clone(), now.clone()] {
        let original = CapturedReadRef::new(
            &definitions,
            id.capture.clone(),
            id.manifest_sha256,
            vec![definitions.snapshot_population().unwrap()],
        )
        .unwrap();
        let mut together = compared_with(before.clone());
        together.query_definitions = Some(QueryDefinitionEvidence {
            source: &definitions,
            read: &original,
            rows: &[],
            selected_rows: 0,
            read_complete: true,
        });
        let result = query_compilation::saved(&after, &together);
        if id.capture == then.capture || id.capture == now.capture {
            assert_eq!(result.err().unwrap().detail, DeliveryProblem::InvalidContract.error().detail);
        } else {
            let MssqlReport::QueryCompilation(report) = result.unwrap() else { panic!() };
            assert!(report.definition_read.is_some());
            assert!(report.comparison.is_some());
        }
    }
}

struct Kept<'a>(&'a Source, Fact);

impl SavedRows<Fact> for Kept<'_> {
    fn fact(&self, _: &str) -> Result<&Fact> {
        Ok(&self.1)
    }
    fn reference(&self, _: &str) -> String {
        "row 1".into()
    }
    fn scope(&self) -> Result<Option<&Fact>> {
        Ok(None)
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.0.context.target, &self.0.context.partition)
    }
}

/// Two exports are about the same queries only if both say the same, and a server of one's own can restore a database.
#[test]
fn an_export_says_whose_query_ids_it_lists_as_far_as_anybody_knows() {
    let azure = inventory("2020-01-01T08:00:00Z", 1);
    let (local, _) = crate::authority::fixture::local();
    let mut of_an_unknown_run = local.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut of_an_unknown_run.partition else { unreachable!() };
    *epoch = None;
    let [own, older] = [local, of_an_unknown_run]
        .map(|context| Source::new(context, MssqlDataset::QueryCompilation, QUERY_COMPILATION.id, 1));
    let known = |id: &str| QueryIdGeneration::Known { id: id.into() };
    let shown = |source: &Source, query_ids: QueryIdGeneration| {
        let fact = || Fact::MssqlQueryCompilation(Box::new(statement(1, &query_ids)));
        let rows = [source.row(statement(1, &query_ids).key().unwrap(), fact())];
        let report = query_compilation::saved(&source.read(&capture("now"), &rows), &admitted()).unwrap();
        let entry = query_compilation::local(&report, &Kept(source, fact()), None).unwrap()["entries"][0].clone();
        assert_eq!(
            (&entry["reference"], &entry["historical_native_identity"]["query_id"]),
            (&json!("row 1"), &json!("1"))
        );
        ["database_namespace", "database_state"].map(|name| entry["historical_native_identity"][name].clone())
    };
    let [of_azure, of_own] = [&azure, &own].map(|source| json!(source.context.target.telemetry_id().unwrap()));
    assert_eq!(shown(&azure, QueryIdGeneration::InTarget), [of_azure, Value::Null]);
    assert_eq!(shown(&own, known("before")), [of_own.clone(), json!("before")]);
    assert_eq!(shown(&own, known("after a restore")), [of_own.clone(), json!("after a restore")]);
    assert_eq!(
        shown(&older, known("before")),
        [of_own, json!("before")],
        "the database says it, not the run of its server"
    );
    let unknown = QueryIdGeneration::Unknown { refusal: None };
    assert_eq!(shown(&own, unknown), [Value::Null, Value::Null], "its name alone is no owner");
}
