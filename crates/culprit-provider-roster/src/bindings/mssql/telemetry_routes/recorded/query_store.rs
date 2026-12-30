//! Query Store belongs to a database, and each server that has a copy of it can answer. So what it saved about a query
//! belongs together, whichever server said it: the hour of a run, what was compiled, and the text of the statement.
use super::*;
use crate::bindings::mssql::scripted::compilation::selected::{FailedRun, ask_about, stored_answer};
use culprit_model::{plan::DefinitionPayload, workload::StatementOrigin};
use culprit_mssql::{
    query_store::{identity::query_identity, reads::fixture::compilation_row},
    source_read::query_compilation::QueryCompilationSelection,
};
use culprit_protocol::{
    NativeReadContext,
    captured_snapshot::HeaderSource,
    query_definitions::{NativeDefinitionIdentity, QueryDefinition},
};

/// What the recorded query says.
const STATEMENT: &str = "select amount from orders";

/// Each server that answers this read, and the copies of its database that only can be read.
fn all_servers() -> (&'static CaptureRead, Vec<(String, Recorded, bool)>) {
    let (read, servers) = recorded().find(|(read, _)| read.id == "mssql.query-compilation").unwrap();
    let with_its_copy = |server: Recorded| {
        let (on, copy) = (format!("{:?}", server.product), server.read_only(IsACopy));
        [(format!("a copy of {on}"), copy, false), (on, server, true)]
    };
    (read, servers.into_iter().flat_map(with_its_copy).collect())
}

/// The run of the recorded query that failed two hours before, as this server's Query Store has it.
fn failed_run(server: &Recorded, reader: NativeReadContext) -> FailedRun {
    let hour = ["2020-01-01T03:00:00Z", "2020-01-01T04:00:00Z"];
    let earlier = NativeReadContext { observed_from: hour[1].into(), observed_until: hour[1].into(), ..reader };
    FailedRun::of(query_identity(&compilation_row()).unwrap(), server.query_ids(), hour, earlier)
}

#[tokio::test]
async fn the_question_about_a_failed_query_gets_its_answer_from_every_server() {
    let (read, servers) = all_servers();
    let mut answered = BTreeSet::new();
    for (on, server, is_writable) in &servers {
        let mut request = request(read, server).await;
        let CollectionSelection::SourceRead { focus, execution } = &request.selection else { continue };
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. }) = &focus.prerequisite
        else {
            continue;
        };
        let run = failed_run(
            server,
            NativeReadContext {
                target: focus.target.clone(),
                partition: execution.partition().clone(),
                database_writable: Some(*is_writable),
                observed_from: String::new(),
                observed_until: String::new(),
            },
        );
        ask_about(&run.source, &run.row, &mut request);
        let answer = play(read, &request, (server, OpenedBy::Somebody), None).await.answer;
        let (capture, records) = answer.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        let answer = stored_answer((&run.source, &run.row), &request, &capture, records);
        let MssqlAnswer::QueryCompilation(answer) = answer else { panic!("{on}: another question") };
        assert!(matches!(answer.selection, QueryCompilationSelection::Observed { .. }), "{on}: {:?}", answer.selection);
        answered.insert(on.clone());
    }
    let all: BTreeSet<_> = servers.iter().map(|(on, ..)| on.clone()).collect();
    assert_eq!((answered, all.len()), (all, 8), "four products, each with a copy");
}

#[tokio::test]
async fn the_check_of_compile_counters_reads_them_with_the_history_of_their_database() {
    let (read, servers) = all_servers();
    let mut has_its_text = BTreeMap::new();
    for (on, server, is_writable) in &servers {
        let request = request(read, server).await;
        if matches!(request.selection, CollectionSelection::SourceRead { .. }) {
            continue;
        }
        let answer = play(read, &request, (server, OpenedBy::Somebody), None).await.answer;
        let (capture, records) = answer.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        let records: Vec<_> = records.iter().map(|record| export(&capture, record).unwrap()).collect();
        let reader = capture.operational_context().unwrap();
        let run = failed_run(server, NativeReadContext { database_writable: Some(*is_writable), ..reader });
        let identity = query_identity(&compilation_row()).unwrap();
        let statement = QueryDefinition {
            id: identity.definition_id(&run.source).unwrap(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            identity,
            variant_family: None,
            context: Default::default(),
            context_available: true,
            source_text_bytes: None,
            sql: DefinitionPayload::from_redacted_text(STATEMENT.into()),
        };
        let statement = TelemetryRecord::QueryDefinition(statement);
        let saved = [ExportedRecord::new(&run.source, &run.row.capture, statement).unwrap(), run.row.clone()];
        let analysis = analyze_records((&capture, &records), Some((&run.source, &saved))).expect("a check reads them");
        let analysis = analysis.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        let read = serde_json::to_string(&analysis.report).unwrap();
        has_its_text.insert(on.clone(), read.contains(STATEMENT));
    }
    // The capture of the counters doesn't save which state of an own server's database their queries are from.
    // So their text isn't found there today. That's number 60 in the tracker.
    let expected = ["AzureDatabase", "ElasticPool", "ManagedInstance", "SqlServer"].into_iter().flat_map(|on| {
        let is_known = on == "AzureDatabase" || on == "ElasticPool";
        [(on.to_owned(), is_known), (format!("a copy of {on}"), is_known)]
    });
    assert_eq!(has_its_text, expected.collect());
}
