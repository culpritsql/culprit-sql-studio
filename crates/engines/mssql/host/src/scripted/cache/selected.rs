use super::*;
use crate::saved;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::{
    plan_cache::runtime::CachedStatementContext,
    source_read::named_statement::fixture::{asked_after_answer, held_by},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
fn authority(at: &str, writable: bool) -> NativeRow {
    replace(
        &database_context(3),
        &[
            ("observed_at", Val::Text(at.into())),
            ("selected_database_id", Val::Int(7)),
            ("catalog_database_id", Val::Int(7)),
            ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
        ],
    )
}
#[derive(Clone, Copy)]
enum Failure {
    None,
    ForeignPlan,
    InitialRoleChanged,
    FinalRoleChanged,
    Cancelled,
}
fn row_of(selected: &CachedStatementContext) -> NativeRow {
    replace(
        &native::frame(CacheRead::RetainedPlans, Some(true)),
        &[
            ("database_id", Val::Int(7)),
            ("plan_handle", Val::Text(selected.identity.plan_handle.for_the_server().unwrap().into())),
            ("sql_handle", Val::Text(selected.identity.sql_handle.for_the_server().unwrap().into())),
            ("statement_start_offset", Val::Int(selected.identity.statement_start_bytes.into())),
            ("statement_end_offset", Val::Int(selected.identity.statement_end_bytes.into())),
            ("creation_time", Val::Text(selected.identity.created_without_offset.clone())),
            ("plan_generation_num", Val::Int(selected.identity.plan_generation.parse().unwrap())),
            ("query_hash", Val::Text(selected.query_hash.clone().unwrap())),
        ],
    )
}
pub(crate) async fn plan_question() -> (CollectionRequest, StreamScript) {
    let (request, _, script) = asked(13, Failure::None).await;
    (request, script)
}
async fn fixture(total: u32, failure: Failure) -> (Source, CollectionRequest, CachedStatementContext, Arc<ReadTrace>) {
    let (request, selected, script) = asked(total, failure).await;
    let (source, trace) = bind(CacheRead::RetainedPlans, &request, script);
    (source, request, selected, trace)
}
async fn asked(total: u32, failure: Failure) -> (CollectionRequest, CachedStatementContext, StreamScript) {
    let before = authority("2020-01-01T12:00:03Z", true);
    let metadata = instance_metadata();
    let epoch = instance_epoch(100);
    let owner = native::original_owner(metadata.clone(), epoch.clone(), before.clone()).await;
    let (asked, focus) = saved::cached_plan_question();
    assert_eq!(asked, owner);
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context, .. }) =
        &focus.prerequisite
    else {
        panic!()
    };
    let selected = context.as_ref().clone();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead {
            focus: Box::new(focus),
            execution: Box::new(
                SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
                    &owner,
                )
                .unwrap(),
            ),
        },
        budget: bounded_budget(&CollectionBudget { max_queries: total, ..CollectionBudget::default() }),
    };
    let mut row = row_of(&selected);
    let expected = native::binding_row(row.clone());
    let replies = vec![
        Ok(vec![metadata.clone()]),
        Ok(vec![epoch.clone()]),
        Ok(vec![if matches!(failure, Failure::InitialRoleChanged) {
            authority("2020-01-01T12:00:03Z", false)
        } else {
            before
        }]),
        Ok(vec![instance_pressure()]),
        Ok(vec![native::feature(1, 1)]),
        Ok(vec![NativeRow::of(&[("value", Val::Int(1))])]),
        Ok(vec![instance_pressure()]),
        Ok(vec![expected]),
        Ok(vec![metadata]),
        Ok(vec![epoch]),
        Ok(vec![authority("2020-01-01T12:00:04Z", !matches!(failure, Failure::FinalRoleChanged))]),
    ];
    if matches!(failure, Failure::ForeignPlan) {
        row = replace(&row, &[("plan_handle", Val::Text("0xDEAD".into()))]);
    }
    let script = StreamScript {
        replies,
        batches: vec![Ok(ReadBatch { rows: vec![row], complete: true })],
        unconfirmed_shutdown: matches!(failure, Failure::Cancelled),
        pause_batches: matches!(failure, Failure::Cancelled),
        ..Default::default()
    };
    (request, selected, script)
}
async fn consume(source: &mut Source) -> culprit_model::Result<Vec<TelemetryRecord>> {
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await?
    else {
        panic!()
    };
    assert!(next_cursor.is_none());
    Ok(records)
}
#[tokio::test]
async fn selected_original_uses_one_native_payload_and_binding_reader_with_exact_parameters_and_no_azure_shortcut() {
    let (mut source, request, selected, trace) = fixture(13, Failure::None).await;
    let initial = source.describe().await.unwrap();
    assert!(initial.matches_request(&request).is_ok());
    let records = consume(&mut source).await.unwrap();
    assert_eq!(records.len(), 1);
    let completion = source.finish().await.expect("selected retained source final native proof");
    let completed = initial.completed(completion).expect("selected retained completed description").unwrap();
    assert!(matches!(
        completed.observation,
        SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(_)), scope: Some(_), .. }
    ));
    assert_eq!(source.query_count(), 12);
    assert_eq!(trace.stream_count(), 1);
    let calls = &trace.calls();
    let payloads = calls.iter().filter(|call| call.sql.contains("SELECT TOP (@P1) qs.plan_handle")).collect::<Vec<_>>();
    let [payload] = payloads.as_slice() else { panic!() };
    assert!(
        matches!(&payload.parameters[1],Parameter::Text(value) if Some(value.as_str()) == selected.identity.plan_handle.for_the_server())
    );
    assert!(
        matches!(&payload.parameters[2],Parameter::Text(value) if Some(value.as_str()) == selected.identity.sql_handle.for_the_server())
    );
    assert!(
        matches!(&payload.parameters[3],Parameter::Integer(value) if *value == i64::from(selected.identity.statement_start_bytes))
    );
    assert!(
        matches!(&payload.parameters[4],Parameter::Integer(value) if *value == i64::from(selected.identity.statement_end_bytes))
    );
    assert_eq!(calls.iter().filter(|call| call.sql == native::binding_sql()).count(), 1);
    for call in calls {
        assert!(!call.sql.contains("sys.query_store"));
        let without_profile_availability = call.sql.replace("OBJECT_ID(N'sys.dm_exec_query_profiles')", "NULL");
        assert!(
            !without_profile_availability.contains("dm_exec_query_profiles"),
            "the existing layout probe may check availability but must not read operator profiles"
        );
    }
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
pub(crate) async fn statements_question() -> (CollectionRequest, StreamScript) {
    let (metadata, epoch) = (instance_metadata(), instance_epoch(100));
    let before = authority("2020-01-01T12:00:03Z", true);
    let owner = native::original_owner(metadata.clone(), epoch.clone(), before.clone()).await;
    let (asked, mut focus) = saved::cached_plan_question();
    assert_eq!(asked, owner);
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context, .. }) =
        &focus.prerequisite
    else {
        panic!()
    };
    let row = replace(&native::frame(CacheRead::StatementDefinitions, Some(true)), &[("database_id", Val::Int(7))]);
    let statements = vec![held_by("56", context.as_ref().into())];
    focus.question = SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions);
    focus.prerequisite = SourceReadPrerequisite::Mssql(asked_after_answer(statements));
    let execution = Box::new(SourceReadExecutionScope::from_context(focus.question, &owner).unwrap());
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution },
        budget: CollectionBudget::default(),
    };
    let opening = [metadata.clone(), epoch.clone(), before, instance_pressure(), instance_pressure()];
    let closing = [metadata, epoch, authority("2020-01-01T12:00:04Z", true)];
    let script = StreamScript {
        replies: opening.into_iter().chain(closing).map(|row| Ok(vec![row])).collect(),
        batches: vec![Ok(ReadBatch { rows: vec![row], complete: true })],
        ..Default::default()
    };
    (request, script)
}
#[tokio::test]
async fn the_statements_that_an_incident_names_come_back_through_the_installed_source() {
    let (request, script) = statements_question().await;
    let (mut source, _) = bind(CacheRead::StatementDefinitions, &request, script);
    let initial = source.describe().await.unwrap();
    initial.matches_request(&request).unwrap();
    assert_eq!(consume(&mut source).await.unwrap().len(), 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    completed.matches_request(&request).unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn total_thirteen_pays_setup_once_and_twelve_cannot_skip_final_native_identity() {
    let (mut source, request, _, _) = fixture(12, Failure::None).await;
    assert_eq!(request.budget.max_queries, 12);
    source.describe().await.unwrap();
    consume(&mut source).await.unwrap();
    let error = source.finish().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 11);
    let ceiling = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(ceiling.max_queries, 13);
}
#[tokio::test]
async fn foreign_native_locator_or_cancelled_stream_never_retries_or_lends_final_authority() {
    let (mut source, _, _, _) = fixture(13, Failure::ForeignPlan).await;
    source.describe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&consume(&mut source).await.unwrap_err()), CollectionStop::SourceChanged);
    let calls = source.query_count();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);
    let (mut source, _, _, _) = fixture(13, Failure::Cancelled).await;
    source.describe().await.unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), consume(&mut source)).await.is_err());
    let calls = source.query_count();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);
}

#[tokio::test]
async fn retained_question_rejects_foreign_questions_and_lost_execution_authority() {
    let (mut source, mut request, _, trace) = fixture(13, Failure::InitialRoleChanged).await;
    let wrong = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);
    let CollectionSelection::SourceRead { focus, .. } = &mut request.selection else { panic!("selected read") };
    focus.question = wrong;
    let (driver, wrong_trace) = StreamScript::default().provider("fixture.invalid", 1433).unwrap();
    assert!(MssqlBinding(driver).declared_source(row("mssql.retained-plans"), &request, None).is_err());
    assert!(wrong_trace.calls().is_empty());
    let (driver, wrong_trace) = StreamScript::default().provider("fixture.invalid", 1433).unwrap();
    assert!(
        MssqlBinding(driver).telemetry_source(culprit_provider_contract::TelemetryRequest::Ordinary(&request)).is_err()
    );
    assert!(wrong_trace.calls().is_empty());
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut source, _, _, _) = fixture(13, Failure::FinalRoleChanged).await;
    source.describe().await.unwrap();
    consume(&mut source).await.unwrap();
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Changed));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
