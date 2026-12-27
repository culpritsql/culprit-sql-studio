//! Only a settled read of the authenticated participants may add text to an earlier lock incident.
use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_mssql::activity::blocking::statements::{BlockingStatements, SOURCE};

async fn request() -> CollectionRequest {
    let (focus, chain) = chain_of(vec![waiter(), owner()]).await;
    for_participants(focus, chain)
}

fn for_participants(focus: ActivityRequestFocus, chain: AskedChain) -> CollectionRequest {
    let question = DiagnosticFocus::own(MssqlDiagnosticFocus::BlockingStatements { focus: Box::new(focus), chain });
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: question.activity_selection().unwrap(),
        budget: CollectionBudget::default(),
    }
}

fn answer(description: &CollectionDescription) -> &BlockingStatements<ActivityObservation> {
    let Some(EngineFact::Mssql(scope)) = description.observation.engine_scope() else { panic!("native answer") };
    let MssqlFact::BlockingStatementsScope { result } = scope else { panic!("statement answer") };
    result
}

fn replies(texts: std::result::Result<Vec<NativeRow>, ScriptError>) -> Replies {
    let mut values = bound();
    values.push(Ok(vec![instance_pressure_row()]));
    values.push(texts);
    values.extend(bound());
    values
}

fn text() -> NativeRow {
    text_of(0, "SELECT * FROM dbo.orders WHERE reference='private-secret'")
}

#[tokio::test]
async fn one_client_lookup_names_the_waiter_without_claiming_a_new_observation_of_the_wait() {
    let request = request().await;
    let (mut source, trace) = open_source(replies(Ok(vec![text()])), &request, Some(1));
    let description = source.describe().await.unwrap();
    description.matches_request(&request).unwrap();
    assert_eq!(description.source, SOURCE);
    assert!(description.observation.focused_blocking_result().is_none());
    let result = answer(&description);
    assert!(about(&result.statements.answers, "42").has_text());
    assert!(result.statements.answers.iter().all(|answer| answer.lock.is_none() && answer.held.is_none()));
    assert!(!serde_json::to_string(&description).unwrap().contains("private-secret"));
    assert!(drain(&mut *source, TelemetryStream::OperationalSamples).await.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let calls = trace.calls();
    assert_eq!(calls.iter().filter(|call| call.sql.contains("dm_exec_sql_text(")).count(), 1);
    for excluded in ["sys.objects", "sys.indexes", "dm_tran_locks", "dm_exec_query_plan", "dm_exec_query_stats"] {
        assert!(calls.iter().all(|call| !call.sql.contains(excluded)), "{excluded}");
    }
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn refusal_is_recorded_against_the_statements_and_never_opens_a_catalog_fallback() {
    let request = request().await;
    for (error, missing) in lost_answers() {
        let (mut source, trace) = open_source(replies(Err(error)), &request, Some(1));
        if missing == PayloadUnavailable::NotInTime {
            let error = source.describe().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
            assert!(trace.calls().last().unwrap().sql.contains("dm_exec_sql_text("));
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.close_count(), 1);
            continue;
        }
        let description = source.describe().await.unwrap();
        description.matches_request(&request).unwrap();
        let result = answer(&description);
        assert!(result.statements.has_gaps());
        assert_eq!(about(&result.statements.answers, "42").statement, unavailable(missing));
        assert!(drain(&mut *source, TelemetryStream::OperationalSamples).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.calls().iter().filter(|call| call.sql.contains("dm_exec_sql_text(")).count(), 1);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn even_a_refusal_answers_only_the_original_chain() {
    let (focus, chain) = chain_of(vec![waiter(), owner()]).await;
    let request = for_participants(focus.clone(), chain.clone());
    let refused = scripted::refusal(ErrorCode::PermissionDenied, 300);
    let (mut source, _) = open_source(replies(Err(refused)), &request, Some(1));
    let description = source.describe().await.unwrap();
    description.matches_request(&request).unwrap();
    let result = answer(&description);
    assert_eq!(result.asked, chain);
    assert!(result.statements.has_gaps());
    let mut omitted = chain.clone();
    assert!(omitted.members.pop().is_some());
    assert!(description.matches_request(&for_participants(focus.clone(), omitted)).is_err());
    let mut invented = chain;
    invented.left_out += 1;
    assert!(description.matches_request(&for_participants(focus, invented)).is_err());
    assert!(drain(&mut *source, TelemetryStream::OperationalSamples).await.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_load_and_a_changed_server_prevent_any_statement_claim() {
    let request = request().await;
    let mut missing = bound();
    missing.push(Ok(Vec::new()));
    let (mut source, trace) = open_source(missing, &request, Some(1));
    let error = source.describe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::PressureUnavailable);
    assert!(trace.calls().iter().all(|call| !call.sql.contains("dm_exec_sql_text(")));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut changed = replies(Ok(vec![text()]));
    changed[6] = Ok(vec![instance_epoch(200)]);
    let (mut source, _) = open_source(changed, &request, Some(1));
    let error = source.describe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
