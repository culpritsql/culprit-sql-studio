use super::{AnswerRows, invalid, while_readable};
use crate::dataset::MssqlDataset;
use crate::{
    query_store::{
        definitions::ReferencedPlan,
        fragment::QueryStoreFragment,
        reads::{
            compilation::CompilationLayout,
            fixture::{compilation_row, record, runtime_row},
        },
    },
    read_sources::query_store::{QUERY_COMPILATION, QUERY_STORE},
    source_read::query_compilation::{QueryCompilationAnswer, QueryCompilationSelection},
    test_support::{
        database_followup, request_memory,
        saved::{Fact, Row, Source, capture, receipt},
        task_space,
    },
};
use culprit_model::{EngineId, NativePlanIdentity, Roster, SourceState, TelemetryInterval};
use culprit_mssql_portable::PROFILE;
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream,
    derived_diagnosis::explanation::IncidentExplanation,
};

fn roster() -> Roster {
    Roster::new([&PROFILE], &[&crate::ID]).unwrap()
}

#[test]
fn the_task_report_requires_the_sql_server_database_and_the_original_task_read() {
    let point = task_space::keeping(1, 2);
    let mut context = request_memory::context();
    context.observed_from = "2020-01-01T12:00:02Z".into();
    context.observed_until = "2020-01-01T12:00:03Z".into();
    let mut source = Source::new(context, MssqlDataset::TaskSpace, &point.source, 1);
    let key = point.key().unwrap();
    let observed = database_followup::row(&point.source, key.clone(), 0);
    let row = source.row(key.clone(), Fact::TaskSpace(Box::new(point)));
    let report =
        |source: &Source| AnswerRows::checked(source, vec![(observed.clone(), &row)], true)?.task_space(&roster());
    let shown = report(&source).unwrap();
    assert_eq!(shown.source_state, Some(SourceState::Collected));
    assert_eq!(shown.entries[0].observation_key, key);
    assert!(AnswerRows::checked(&source, vec![], true).is_err());
    let mut wrong = source.clone();
    wrong.snapshot.dataset = DatasetFields::Native(MssqlDataset::CurrentRequestMemory);
    assert!(report(&wrong).is_err());
    let CollectionTarget::Database(database) = &mut source.context.target else { unreachable!() };
    database.engine = EngineId::from_static("other-owner");
    assert!(report(&source).is_err());
}

/// A failed Query Store execution and its follow-up have distinct receipts and observation clocks.
fn failed_query() -> (Source, Row, DiagnosticEvidenceRef, QueryCompilationAnswer) {
    let name = QUERY_COMPILATION.id;
    let mut read = database_followup::receipts(name, SourceState::Collected);
    // The local worker answers for the logical database that owns the Query Store inventory.
    let mut inventory = read.result_context.clone();
    inventory.partition = culprit_protocol::SourcePartition::Target;
    let source = Source::new(inventory, MssqlDataset::QueryCompilation, name, 1);
    let query =
        CompilationLayout::Heaviest.decode(&compilation_row(), &culprit_protocol::QueryIdGeneration::InTarget).unwrap();
    let observed = database_followup::row(name, query.key().unwrap(), 0);
    let selection = QueryCompilationSelection::from_candidates(
        &query.identity,
        &read.result,
        1,
        std::iter::once(Ok((&observed, &query))),
    )
    .unwrap();
    let plan = NativePlanIdentity {
        query: query.identity.clone(),
        plan_id: "4".into(),
        qualifiers: [("initial_compile_at".into(), "2020-01-01T06:00:00Z".into())].into(),
    };
    let references = ReferencedPlan::Identified(plan.into()).statement_references(&source).unwrap();
    let QueryStoreFragment::QueryRuntime(runtime) =
        record(&runtime_row(2500), TelemetryStream::QueryRuntime, references).unwrap()
    else {
        unreachable!()
    };
    read.basis = receipt(&capture("runtime"), NativeRecordIdentity::Runtime(runtime.key.native.clone()), 0);
    let interval = TelemetryInterval {
        native_id: "7".into(),
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T07:00:00Z".into(),
    };
    let answer = QueryCompilationAnswer::from_runtime(read, QUERY_STORE.id, &interval, &runtime, selection).unwrap();
    let row = source.row(query.key().unwrap(), Fact::MssqlQueryCompilation(Box::new(query)));
    (source, row, observed, answer)
}

#[test]
fn compilation_follows_the_selected_receipt_and_does_not_infer_a_failure_from_its_absence() {
    let (source, row, observed, answer) = failed_query();
    let roster = roster();
    let rows = AnswerRows::checked(&source, vec![(observed.clone(), &row)], true).unwrap();
    let shown = rows
        .compilation(&answer, &roster, |reference| {
            assert_eq!(reference, &observed);
            Ok(Some(&row))
        })
        .unwrap();
    assert!(!shown.claims.is_empty());
    assert!(shown.action.is_some());
    let partial = culprit_model::message!("view.compilation.limit.source_partial");
    assert!(!shown.limitations.contains(&partial));
    let mut incomplete = source.clone();
    incomplete.snapshot.records = 2;
    incomplete.snapshot.sources[0].records = 2;
    let retained = AnswerRows::checked(&incomplete, vec![(observed.clone(), &row)], false).unwrap();
    let limited = retained.compilation(&answer, &roster, |_| Ok(Some(&row))).unwrap();
    assert_eq!(limited.claims, shown.claims);
    assert!(limited.limitations.contains(&partial));

    let sparse = AnswerRows::checked(&source, vec![], false).unwrap();
    let absent = sparse.compilation(&answer, &roster, |_| Ok(None::<&Row>)).unwrap();
    assert!(absent.claims.is_empty());
    assert!(absent.action.is_none());
    assert!(sparse.compilation(&answer, &roster, |_| Err::<Option<&Row>, _>(invalid())).is_err());
    let mut local = source.clone();
    local.context.partition = answer.result_context.partition.clone();
    let local_rows = AnswerRows::checked(&local, vec![(observed.clone(), &row)], true).unwrap();
    assert!(local_rows.compilation(&answer, &roster, |_| Ok(Some(&row))).is_err());
    let mut foreign = source.clone();
    foreign.snapshot.sources[0].source = "different-source".into();
    let rows = AnswerRows::checked(&foreign, vec![(observed, &row)], true).unwrap();
    assert!(rows.compilation(&answer, &roster, |_| Ok(Some(&row))).is_err());
}

#[test]
fn a_retained_explanation_needs_all_originals_and_propagates_damaged_receipts() {
    let first = database_followup::row("reports", "first".into(), 0);
    let second = database_followup::row("reports", "second".into(), 1);
    let receipts = [&first, &second];
    let explain =
        || IncidentExplanation { action: Some(culprit_model::message!("view.task_space.title")), ..Default::default() };
    let shown = while_readable(|_| Ok(Some(())), receipts, explain).unwrap();
    assert!(shown.action.is_some());
    let gap = while_readable(|wanted| Ok((wanted == &first).then_some(())), receipts, explain).unwrap();
    assert!(gap.action.is_none());
    assert!(while_readable(|_| Err::<Option<()>, _>(invalid()), receipts, explain).is_err());
}
