//! Scripted protocol/ownership controls, not native cost qualification.
use super::{
    scripted::{AFTER, PREP, ScriptedSession, authority, login, platform},
    *,
};
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::{Error, ErrorCode, plan::digest};
use culprit_mssql_knowledge::resources::session_read::{
    MssqlSessionReadWork, NativeReadWorkIssue,
    qualification::{
        AccountingView, CapturedRead, Phase, PhaseView, Qualification, covers_source_window, valid_source_session_work,
    },
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, CollectionStop, ReadConnectionOutcome, ReadConnectionStage, ReadConnectionUse, SourceShutdown,
};
use culprit_read::{ReadProgress, ReadTaskOutcome};
use std::sync::atomic::Ordering;

fn admit_phase(phase: Phase<ClientReadMetrics>) -> Option<Phase<ClientReadMetrics>> {
    phase.admit(ClientReadMetrics::is_valid, ClientReadMetrics::restricted, valid_source_session_work)
}

fn phase_view(phase: &Phase<ClientReadMetrics>) -> PhaseView<'_> {
    let session = phase.session.as_ref();
    PhaseView {
        queries: phase.queries,
        valid: phase.is_valid(ClientReadMetrics::is_valid, ClientReadMetrics::task_count),
        metrics: AccountingView {
            valid: phase.client.is_valid(),
            settled: phase.client.is_settled()
                && session.is_none_or(|work| !work.has_unconfirmed_work() && work.issue.is_none()),
            tasks: phase.client.task_count(),
            bytes: phase.client.charged_bytes(),
            settlement: session.map(|work| work.settlement),
            issue: session.and_then(|work| work.issue),
            interval: session.and_then(|work| work.interval.as_deref()),
        },
        setup: AccountingView {
            valid: phase.session_setup.is_valid(),
            settled: phase.session_setup.is_settled(),
            tasks: phase.session_setup.task_count(),
            bytes: phase.session_setup.charged_bytes(),
            settlement: None,
            issue: None,
            interval: None,
        },
    }
}

fn covers(paid: &Qualification<ClientReadMetrics>, source: &CapturedRead<ClientReadMetrics>, queries: u32) -> bool {
    let session = source.session.as_ref();
    let source_view = AccountingView {
        valid: source.is_valid(ClientReadMetrics::is_valid, ClientReadMetrics::task_count),
        settled: source.client.is_settled()
            && session.is_none_or(|work| !work.has_unconfirmed_work() && work.issue.is_none()),
        tasks: source.client.task_count(),
        bytes: source.client.charged_bytes(),
        settlement: session.map(|work| work.settlement),
        issue: session.and_then(|work| work.issue),
        interval: session.and_then(|work| work.interval.as_deref()),
    };
    covers_source_window(
        &paid.aggregate_budget,
        paid.is_valid(ClientReadMetrics::is_valid, ClientReadMetrics::task_count),
        &phase_view(&paid.preparation),
        &phase_view(&paid.observer),
        &source_view,
        queries,
    )
}

fn scripted_reader(
    source_replies: Vec<ReadResult<Vec<Rec>>>,
    batches: Vec<ReadBatch>,
    budget: CollectionBudget,
) -> QualificationRead<ScriptedSession> {
    super::scripted::scripted_reader(source_replies, batches, budget, admit_phase)
}

fn protocol_reader() -> QualificationRead<ScriptedSession> {
    scripted_reader(vec![Ok(vec![Rec::of(&[("result", Val::Int(42))])])], vec![], CollectionBudget::default())
}
fn body(metrics: &CapturedRead<ClientReadMetrics>) -> &MssqlSessionReadWork<Qualification<ClientReadMetrics>> {
    metrics.session.as_ref().unwrap()
}

fn unconnected_qualification_session() -> ReadSession {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    let admission = Arc::new(Admission::new(CollectionBudget::default()).unwrap());
    ReadSession::qualification(pool, admission)
}

#[test]
fn consumed_transfer_preserves_lifetime_connection_history_and_sealed_preparation_accounting() {
    let mut owner = unconnected_qualification_session();
    let pool = owner.pool.clone();
    let admission = owner.admission.as_ref().unwrap().clone();
    let deadline = owner.deadline;
    let budget = owner.budget.clone();
    let recorder = owner.connection_work.as_ref().unwrap().clone();
    let attempt = recorder.begin();
    let acquire = attempt.phase(ReadConnectionStage::Acquire, None);
    attempt.connection_use(ReadConnectionUse::FreshConnection);
    owner.connection_generation = 7;
    attempt.acquired(owner.connection_generation);
    owner.session_setup.as_ref().unwrap().begin("SET LOCK_TIMEOUT 2000 /* culprit */").unwrap().finish(true);
    acquire.finish(ReadConnectionOutcome::Completed);

    let preparation_sql = [
        "SELECT /* culprit */ @@SPID AS session_id",
        "SELECT /* culprit */ SERVERPROPERTY('EngineEdition') AS edition",
        "SELECT /* culprit */ SYSUTCDATETIME() AS observed_at",
    ];
    for (index, sql) in preparation_sql.iter().enumerate() {
        admission.start().unwrap();
        owner.queries += 1;
        let template = owner.metrics.begin(sql);
        let first_query =
            (index == 0).then(|| attempt.phase(ReadConnectionStage::FirstQuery, Some(digest(sql.as_bytes()))));
        owner.metrics.finish(
            template.as_deref(),
            Duration::ZERO,
            &ReadProgress::default(),
            &ReadTaskOutcome::default(),
        );
        if let Some(first_query) = first_query {
            first_query.finish(ReadConnectionOutcome::Completed);
        }
    }
    let preparation = admit_phase(owner.accounting().unwrap()).unwrap();
    assert_eq!(preparation.queries, 3);
    assert_eq!(preparation.client.templates.len(), 3);
    assert!(preparation.client.templates.iter().all(|template| template.completed_tasks == 1));
    assert_eq!(preparation.session_setup.templates.len(), 1);
    assert_eq!(admission.state.lock().unwrap().queries, 4);
    assert!(owner.first_query_attempt.is_none());
    assert!(owner.client.is_none(), "this component control creates no native session or readiness proof");

    let source = owner.into_source_phase();
    assert!(Arc::ptr_eq(&source.pool, &pool));
    assert!(Arc::ptr_eq(source.admission.as_ref().unwrap(), &admission));
    assert_eq!(source.deadline, deadline);
    assert_eq!(source.budget, budget);
    assert_eq!(source.connection_generation, 7);
    assert!(source.cancellation_confirmed);
    assert_eq!(source.queries(), 0);
    assert!(source.session_setup.is_none());
    assert!(source.first_query_attempt.is_none(), "the first preparation query remains the original FirstQuery");
    let source_metrics = source.source_metrics().unwrap();
    assert!(source_metrics.client.templates.is_empty());
    assert_eq!((source_metrics.client.active_tasks, source_metrics.client.untracked_tasks), (0, 0));
    assert!(source_metrics.session.is_none(), "transfer does not manufacture a native boundary");
    assert_eq!(source_metrics.client.connection_work, preparation.client.connection_work);
    let sealed = preparation.clone();

    // An external handle still observes the same lifetime recorder. Its uncertainty cannot be erased by transfer.
    drop(recorder.begin().phase(ReadConnectionStage::Acquire, None));
    let updated = source.source_metrics().unwrap();
    assert_eq!(updated.client.connection_work.as_ref().unwrap().attempted, 2);
    assert!(updated.has_unconfirmed_work(ClientReadMetrics::has_unconfirmed_work));
    assert_eq!(preparation, sealed, "the sealed preparation snapshot does not alias the live recorder");
    assert_eq!(preparation.client.connection_work.as_ref().unwrap().attempted, 1);
    assert!(!preparation.client.has_unconfirmed_work());
    assert_eq!(admission.state.lock().unwrap().queries, 4, "the consumed transfer dispatches and charges nothing");
}

#[test]
fn consumed_transfer_preserves_the_pending_first_query_token_on_the_same_attempt() {
    let mut owner = unconnected_qualification_session();
    let recorder = owner.connection_work.as_ref().unwrap().clone();
    let attempt = recorder.begin();
    let acquire = attempt.phase(ReadConnectionStage::Acquire, None);
    attempt.connection_use(ReadConnectionUse::AuthenticatedReuse);
    owner.connection_generation = 3;
    attempt.acquired(owner.connection_generation);
    acquire.finish(ReadConnectionOutcome::Completed);
    owner.first_query_attempt = Some(attempt);
    let before = recorder.snapshot().unwrap();

    // This tests only consumed state transfer, without claiming this unconnected owner is ready for qualification.
    let mut source = owner.into_source_phase();
    let pending = source.first_query_attempt.take().expect("the held attempt survives its owner transfer");
    let template = digest(b"SELECT /* culprit */ pending_first_query");
    pending.phase(ReadConnectionStage::FirstQuery, Some(template.clone())).finish(ReadConnectionOutcome::Completed);
    assert!(source.first_query_attempt.is_none());
    let work = source.source_metrics().unwrap().client.connection_work.unwrap();
    assert!(work.is_valid());
    assert_eq!(work, Box::new(recorder.snapshot().unwrap()));
    assert_eq!(work.attempted, 1);
    assert_eq!(work.attempts[0].reader_generation.as_deref(), Some("3"));
    assert_eq!(work.attempts[0].phases.len(), 2);
    assert_eq!(work.attempts[0].phases[1].stage, ReadConnectionStage::FirstQuery);
    assert_eq!(work.attempts[0].phases[1].template_id.as_deref(), Some(template.as_str()));
    assert_eq!(before.attempts[0].phases.len(), 1);
    assert_eq!(source.queries(), 0, "observing a token does not fabricate a dispatched query");
}

#[tokio::test]
async fn before_first_dispatch_and_final_before_release_use_one_original_session_and_paid_phases() {
    let mut reader = protocol_reader();
    let trace = reader.observer.trace.clone();
    assert_eq!(reader.query("SELECT /* culprit */ 42 AS result", vec![], 1).await.unwrap().len(), 1);
    reader.finish_measurement().await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let metrics = reader.source_metrics().unwrap();
    let work = body(&metrics);
    let interval = work.interval.as_ref().unwrap();
    assert_eq!(interval.initial.query_ordinal, 0);
    assert_eq!(interval.latest.as_ref().unwrap().query_ordinal, 1);
    assert_eq!(interval.session.id, "71");
    assert_eq!(interval.reader_generation, "1");
    assert_eq!(interval.initial.cpu_ms.as_deref(), Some("10"));
    assert_eq!(interval.latest.as_ref().unwrap().cpu_ms.as_deref(), Some("20"));
    let paid = work.qualification_work.as_ref().unwrap();
    assert!(covers(paid, &metrics, 1));
    assert_eq!(paid.preparation.queries, 3);
    assert_eq!(paid.observer.queries, 6);
    assert_eq!(reader.admission.state.lock().unwrap().queries, 10);
    assert_eq!(reader.owner.as_ref().unwrap().io.calls.len(), 4, "original preparation calls remain retained");
    let trace = trace.lock().unwrap();
    let sample = trace.iter().position(|sql| sql.starts_with("observer:SELECT") && sql.contains(" AS cpu_ms")).unwrap();
    let source = trace.iter().position(|sql| sql == "source:SELECT /* culprit */ 42 AS result").unwrap();
    assert!(sample < source);
    assert_eq!(trace[trace.len() - 2..], ["source:close", "observer:close"]);
    assert_eq!(reader.observer.closed.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn streaming_keeps_original_phase_open_until_terminal_batch_and_final_boundary() {
    let mut reader = scripted_reader(
        vec![],
        vec![
            ReadBatch { rows: vec![Rec::of(&[("value", Val::Int(1))])], complete: false },
            ReadBatch { rows: vec![], complete: true },
        ],
        CollectionBudget::default(),
    );
    reader.begin_stream("SELECT /* culprit */ value FROM native_catalog", vec![], 2).await.unwrap();
    assert!(!reader.next_batch().await.unwrap().complete);
    assert_eq!(reader.source_metrics().unwrap().client.active_tasks, 1);
    assert!(reader.next_batch().await.unwrap().complete);
    reader.finish_measurement().await.unwrap();
    let _ = reader.close().await;
    let metrics = reader.source_metrics().unwrap();
    assert!(covers(body(&metrics).qualification_work.as_ref().unwrap(), &metrics, 1));
}
#[tokio::test]
async fn close_during_partial_stream_never_dispatches_an_observer_repair() {
    let mut reader =
        scripted_reader(vec![], vec![ReadBatch { rows: vec![], complete: false }], CollectionBudget::default());
    reader.begin_stream("SELECT /* culprit */ native_stream", vec![], 1).await.unwrap();
    let observed = reader.observer.queries();
    let _ = reader.close().await;
    assert_eq!(reader.observer.queries(), observed);
    let metrics = reader.source_metrics().unwrap();
    assert_eq!(body(&metrics).issue, Some(NativeReadWorkIssue::MissingFinalObservation));
    assert!(!covers(body(&metrics).qualification_work.as_ref().unwrap(), &metrics, 1));
}
#[tokio::test]
async fn failed_source_and_failed_observer_forbid_final_queries_and_preserve_original_error() {
    for observer_failure in [false, true] {
        let mut reader = protocol_reader();
        if observer_failure {
            reader.observer.io = FakeRead::new(vec![Err(ReadError::Source(invalid_data()))]);
        } else {
            reader.owner.as_mut().unwrap().io = FakeRead::new(vec![
                Ok(vec![Rec::of(&[("session_id", Val::Int(71)), ("login_time", Val::Text(login(71)))])]),
                Ok(vec![platform()]),
                Ok(vec![authority(PREP, 71, 1)]),
                Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "private-source-error"))),
            ]);
        }
        let Err(error) = reader.query("SELECT /* culprit */ original_source", vec![], 1).await else {
            panic!("expected original failure")
        };
        if !observer_failure {
            assert_eq!(error.into_error().code, ErrorCode::PermissionDenied);
        }
        let calls = reader.observer.queries();
        assert!(reader.finish_measurement().await.is_err());
        let _ = reader.close().await;
        assert_eq!(reader.observer.queries(), calls);
        assert_eq!(reader.observer.closed.load(Ordering::Relaxed), 1);
    }
}
#[tokio::test]
async fn aggregate_budget_and_deadline_cannot_be_renewed_by_source_transition() {
    let mut reader = protocol_reader();
    reader.admission = Arc::new(Admission::new(CollectionBudget { max_queries: 4, ..Default::default() }).unwrap());
    reader.owner.as_mut().unwrap().admission = reader.admission.clone();
    reader.observer.admission = reader.admission.clone();
    assert!(reader.query("SELECT /* culprit */ original_source", vec![], 1).await.is_err());
    assert_eq!(reader.queries(), 0);
    assert_eq!(reader.admission.state.lock().unwrap().queries, 4);
    let observed = reader.observer.queries();
    let _ = reader.close().await;
    assert_eq!(reader.observer.queries(), observed);
    let mut reader = protocol_reader();
    reader.query("SELECT /* culprit */ 42 AS result", vec![], 1).await.unwrap();
    let deadline = reader.admission.deadline;
    reader.admission.state.lock().unwrap().stopped = Some(CollectionStop::TimedOut);
    assert!(reader.finish_measurement().await.is_err());
    assert_eq!(reader.admission.deadline, deadline);
    let observed = reader.observer.queries();
    let _ = reader.close().await;
    assert_eq!(reader.observer.queries(), observed);
}
#[tokio::test]
async fn interrupted_preparation_retains_its_accounting_and_closes_both_original_owners() {
    let mut reader = protocol_reader();
    reader.owner.as_mut().unwrap().io = FakeRead::new(vec![]).pause_on_query(1);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), reader.query("SELECT /* culprit */ original_source", vec![], 1))
            .await
            .is_err()
    );
    let before = reader.observer.queries();
    assert!(reader.query("SELECT /* culprit */ replacement", vec![], 1).await.is_err());
    let _ = reader.close().await;
    assert_eq!(reader.queries(), 0);
    assert_eq!(reader.observer.queries(), before);
    assert_eq!(body(&reader.source_metrics().unwrap()).qualification_work.as_ref().unwrap().preparation.queries, 1);
    assert_eq!(reader.owner.as_ref().unwrap().closed.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn missing_repeated_or_interrupted_finish_cannot_be_repaired_by_cleanup() {
    let mut reader = protocol_reader();
    reader.query("SELECT /* culprit */ 42 AS result", vec![], 1).await.unwrap();
    reader.finish_measurement().await.unwrap();
    let observed = reader.observer.queries();
    assert!(reader.finish_measurement().await.is_err());
    let _ = reader.close().await;
    assert_eq!(reader.observer.queries(), observed);
    assert_eq!(body(&reader.source_metrics().unwrap()).issue, Some(NativeReadWorkIssue::InvalidObservation));
    let mut reader = protocol_reader();
    reader.query("SELECT /* culprit */ 42 AS result", vec![], 1).await.unwrap();
    reader.observer.io = FakeRead::new(vec![]).pause_on_query(1);
    assert!(tokio::time::timeout(Duration::from_millis(5), reader.finish_measurement()).await.is_err());
    let observed = reader.observer.queries();
    let _ = reader.close().await;
    assert_eq!(reader.observer.queries(), observed);
    assert_eq!(body(&reader.source_metrics().unwrap()).issue, Some(NativeReadWorkIssue::MissingFinalObservation));
}
#[test]
fn real_setup_guard_charges_same_parent_and_retains_unconfirmed_dropped_setup() {
    let admission = Arc::new(Admission::new(CollectionBudget { max_queries: 2, ..Default::default() }).unwrap());
    let source = SetupWork::new(admission.clone());
    let observer = SetupWork::new(admission.clone());
    source.begin("SET LOCK_TIMEOUT 2000").unwrap().finish(true);
    drop(observer.begin("SET LOCK_TIMEOUT 2000").unwrap());
    assert!(source.begin("SET LOCK_TIMEOUT 2000").is_err());
    assert_eq!(admission.state.lock().unwrap().queries, 2);
    assert_eq!(source.metrics.snapshot().unwrap().templates[0].completed_tasks, 1);
    assert_eq!(observer.metrics.snapshot().unwrap().templates[0].unconfirmed_cancellations, 1);
}
#[test]
fn shared_byte_limit_remains_sticky_for_all_owners() {
    let admission =
        Admission::new(CollectionBudget { page_bytes: 1024, total_bytes: 1024, ..Default::default() }).unwrap();
    admission.charge(700).unwrap();
    admission.charge(300).unwrap();
    assert_eq!(admission.charge(25), Err(CollectionStop::ByteLimit));
    assert_eq!(admission.start(), Err(CollectionStop::ByteLimit));
}

#[tokio::test]
async fn actual_azure_primary_and_native_namespace_remain_required_before_any_observer_work() {
    for (field, value) in
        [("updateability", Val::Text("READ_ONLY".into())), ("updateability", Val::Null), ("incarnation", Val::Null)]
    {
        let mut reader = protocol_reader();
        reader.owner.as_mut().unwrap().io = FakeRead::new(vec![
            Ok(vec![Rec::of(&[("session_id", Val::Int(71)), ("login_time", Val::Text(login(71)))])]),
            Ok(vec![platform()]),
            Ok(vec![replace(&authority(PREP, 71, 1), &[(field, value)])]),
        ]);
        assert!(reader.query("SELECT /* culprit */ source", vec![], 1).await.is_err(), "{field}");
        assert_eq!(reader.queries(), 0);
        assert_eq!(reader.observer.queries(), 0);
        let _ = reader.close().await;
        assert_eq!(reader.observer.queries(), 0);
    }
}
#[tokio::test]
async fn changed_observer_native_scope_or_transport_forbids_the_final_counter_sample() {
    for (field, value) in [
        ("updateability", Val::Text("READ_ONLY".into())),
        ("incarnation", Val::Text("foreign-logical-guid".into())),
        ("replica_id", Val::Text("41487244-730d-4b83-8e49-d482241c7288".into())),
        ("transport", Val::Null),
    ] {
        let mut reader = protocol_reader();
        reader.query("SELECT /* culprit */ 42 AS result", vec![], 1).await.unwrap();
        let after = if field == "transport" {
            reader.observer.generation = 2;
            authority(AFTER, 72, 2)
        } else {
            replace(&authority(AFTER, 72, 2), &[(field, value)])
        };
        reader.observer.io = FakeRead::new(vec![Ok(vec![platform()]), Ok(vec![after])]);
        assert!(reader.finish_measurement().await.is_err(), "{field}");
        assert_eq!(reader.observer.queries(), 5, "no final sample after contradictory native scope");
        let _ = reader.close().await;
        assert_eq!(reader.observer.queries(), 5);
        assert_ne!(body(&reader.source_metrics().unwrap()).issue, None);
    }
}
