//! An hour of the query history is read when it is over, and that is often long after a poll saw the statement.
use super::{
    answers::{SeenIncidents, analyze_all, real_analysis, slow_update},
    held_up_hour::{self, lock_of},
    *,
};
use crate::collector::{
    delivery::{diagnostic_recovery::load_diagnostic_checkpoint, recovery::stage_and_commit},
    diagnostics::{DiagnosticPolicies, analyze_pending, compare_later_read},
    outbox::{pass, tests::eviction},
};
use culprit_collector::{delivery::recovery::RecoveryStore as _, failing::Stage};
use culprit_core::telemetry::{ActivitySessionContext, DIAGNOSTIC_CONTROLLER_VERSION, SessionNativeContext};
use culprit_model::{
    Counter, QueryHash,
    deadlock::{DeadlockPattern, DeadlockProcess},
    derived_diagnosis::DerivedPlanLink,
    identity::SessionLifecycle,
};
use culprit_mssql::{
    activity::session_context::{MssqlRequestExecution, MssqlSessionContext, MssqlSessionTimeTokens},
    query_store::definitions::STATEMENT_HANDLE,
    request_work::mssql_request_statement_identity,
};
use culprit_protocol::{
    DeadlockEvent, DiagnosticLifecycle, EventHistoryDescription, derived_diagnosis::participants::DerivedHistoryMatch,
};
use tokio_util::sync::CancellationToken;

pub(super) const TEXT: &str = "0900AB";
const BATCH: &str = "0200CD";

/// The slow update with the names that Query Store has for it.
pub(super) fn named_update() -> ActivityObservation {
    let mut row = slow_update();
    let (query, plan) = (plan().query, plan());
    row.database = Some("fixture".into());
    row.query_hash = query.qualifiers.get("query_hash").cloned();
    row.statement_identity = mssql_request_statement_identity(BATCH, 0, -1, 5);
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: row.key.session.generation.clone(),
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request: Some(MssqlRequestExecution {
            transaction_id: None,
            nest_level: None,
            statement_handle: Some(TEXT.into()),
            statement_context: query.qualifiers.get("context_settings_id").cloned(),
            plan_hash: plan.qualifiers.get("plan_hash").cloned(),
            plan_handle: None,
            query_memory: None,
        }),
        transaction: None,
    };
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(native))),
    }));
    row
}

/// The hour in which it ran, with its query and its plan. An hour is only diagnosed if it names who read it.
async fn read_hour(outbox: &mut Outbox) {
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let page = |stream| {
        let mut rows = records(stream);
        for row in &mut rows {
            if let TelemetryRecord::QueryDefinition(query) = row {
                query.context.insert(STATEMENT_HANDLE.into(), TEXT.into());
            }
        }
        rows
    };
    seal_source_records(&mut lease, statement_incidents::owned_source(0), page).await;
    lease.finish().await.unwrap();
}

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

pub(super) async fn diagnose(outbox: &mut Outbox) {
    assert_eq!(analyze_pending(outbox, &policies(), &CancellationToken::new(), 1, None).await.unwrap(), 1);
}

pub(super) async fn compare(outbox: &mut Outbox) -> culprit_model::Result<bool> {
    compare_later_read(outbox, &std::sync::Arc::new(policies())).await
}

/// Two polls see the update, both in the hour that is read later.
async fn open_incident(outbox: &mut Outbox) {
    for at in ["2020-01-01T06:29:58Z", "2020-01-01T06:30:00Z"] {
        eviction::activity(outbox, at, Some(named_update())).await;
        diagnose(outbox).await;
    }
}

/// Another process with the same queue. It takes an analysis only before its first read.
pub(in crate::collector) async fn reopen(outbox: Outbox, root: &Path, analysis: &AutomaticSynthesis) -> Outbox {
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), root).unwrap();
    outbox.recover().await.unwrap();
    install(&mut outbox, analysis).await;
    outbox
}

fn history(answer: &DerivedIncident) -> Option<&DerivedHistoryMatch> {
    let entries = &answer.case.participants.entries;
    entries.iter().flat_map(|entry| &entry.statements).find_map(|statement| statement.statement().history.as_ref())
}

/// Every answer about the one incident, from the first to the last.
pub(super) fn answers(seen: &SeenIncidents) -> Vec<DerivedIncident> {
    let seen = seen.lock().unwrap();
    seen.iter().flat_map(|(incidents, ..)| incidents.clone()).collect()
}

#[tokio::test]
async fn an_incident_gets_its_query_from_the_hour_that_is_read_after_it() {
    for (is_over, starts_again) in [(false, false), (true, false), (true, true)] {
        let case = format!("over: {is_over}, started again: {starts_again}");
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let seen = SeenIncidents::default();
        let analysis = real_analysis(&seen);
        install(&mut outbox, &analysis).await;
        open_incident(&mut outbox).await;
        if is_over {
            eviction::activity(&mut outbox, "2020-01-01T06:31:00Z", None).await;
            diagnose(&mut outbox).await;
        }
        analyze_all(&outbox, &analysis).await;
        let before = answers(&seen).pop().expect("the poll opened an incident");
        assert_eq!(history(&before), None, "{case}");

        read_hour(&mut outbox).await;
        assert!(!compare(&mut outbox).await.unwrap(), "{case}: its own diagnosis comes first");
        diagnose(&mut outbox).await;
        if starts_again {
            outbox = reopen(outbox, &root, &analysis).await;
        }
        let database = source().target.telemetry_id().unwrap();
        outbox.returning().owes_diagnosis(&database);
        assert!(!compare(&mut outbox).await.unwrap(), "{case}: only the archive knows its earlier incidents");
        outbox.returning().settled_diagnosis(&database);
        assert!(compare(&mut outbox).await.unwrap(), "{case}");
        analyze_all(&outbox, &analysis).await;
        let after = answers(&seen).pop().unwrap();
        assert_eq!(after.entry.episode_id, before.entry.episode_id, "{case}");
        assert_eq!(after.entry.revision.get(), before.entry.revision.get() + 1, "{case}");
        assert_eq!(after.entry.lifecycle, before.entry.lifecycle, "{case}: it neither ends nor starts again");
        let Some(DerivedHistoryMatch::Exact { query, plans, .. }) = history(&after) else {
            panic!("{case}: {after:?}")
        };
        let ran: Vec<_> = plans.iter().map(|plan| (&plan.identity, plan.link)).collect();
        assert_eq!(
            (query, ran.as_slice()),
            (&plan().query, [(&plan(), DerivedPlanLink::Running)].as_slice()),
            "{case}"
        );

        // The same hour says nothing new, and neither does the next one that finds the same query.
        let known = answers(&seen).len();
        while compare(&mut outbox).await.unwrap() {}
        read_hour(&mut outbox).await;
        diagnose(&mut outbox).await;
        while compare(&mut outbox).await.unwrap() {}
        analyze_all(&outbox, &analysis).await;
        assert_eq!(answers(&seen).len(), known, "{case}");
    }
}

/// The server ended the update to resolve a deadlock. Its report has only the hash of the statement.
async fn read_deadlock(outbox: &mut Outbox) {
    let read = EventHistoryDescription {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T06:31:00Z".into(),
        observed_at: "2020-01-01T06:31:00Z".into(),
        retained_from: Some("2020-01-01T06:00:00Z".into()),
        read_until: None,
        next: None,
        history_complete: true,
        unavailable_error: None,
    };
    let source = CollectionDescription {
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        observation: SourceObservation::event_history(read),
        ..source()
    };
    let ended = DeadlockProcess {
        id: "process61".into(),
        victim: true,
        session: Some("61".into()),
        database: Some("fixture".into()),
        query_hash: plan().query.qualifiers.get("query_hash").and_then(|hash| QueryHash::read(hash)),
        ..Default::default()
    };
    let deadlock = DeadlockEvent {
        position: digest(b"position"),
        file_id: digest(b"file"),
        file_offset: "0".into(),
        graph_ordinal: 0,
        at: "2020-01-01T06:30:00Z".into(),
        processes: vec![ended, DeadlockProcess { id: "process62".into(), ..Default::default() }],
        resources: vec![],
        pattern: DeadlockPattern::Cycle,
    };
    captured_fixture(outbox, source, vec![TelemetryRecord::Deadlock(deadlock)]).await;
    diagnose(outbox).await;
}

/// A deadlock is over at once, and an incident that is a single moment can get better too.
#[tokio::test]
async fn a_deadlock_gets_the_text_that_its_report_lacks_from_the_hour_that_is_read_after_it() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    read_deadlock(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    let before = answers(&seen).pop().expect("a deadlock is an incident");
    let ended = |answer: &DerivedIncident| {
        let entries = &answer.case.participants.entries;
        entries.iter().find_map(|entry| entry.statements.first()).unwrap().statement().clone()
    };
    assert_eq!((ended(&before).sql.is_available(), history(&before)), (false, None));

    read_hour(&mut outbox).await;
    diagnose(&mut outbox).await;
    assert!(compare(&mut outbox).await.unwrap(), "the hour knows the hash");
    analyze_all(&outbox, &analysis).await;
    let after = answers(&seen).pop().unwrap();
    assert_eq!(after.entry.episode_id, before.entry.episode_id);
    assert_eq!(after.entry.revision.get(), before.entry.revision.get() + 1);
    assert_eq!(before.entry.lifecycle, DiagnosticLifecycle::Happened);
    assert_eq!(after.entry.lifecycle, before.entry.lifecycle, "it stays over");
    assert!(ended(&after).sql.is_available(), "{after:#?}");
    let Some(DerivedHistoryMatch::Family { queries, .. }) = history(&after) else { panic!("{after:#?}") };
    assert_eq!(queries.as_slice(), [plan().query]);
    assert!(!compare(&mut outbox).await.unwrap(), "once is enough");
}

/// Two polls see the update wait for the same lock of session 62, long enough for an incident.
async fn open_chain(outbox: &mut Outbox) {
    for (at, waited_ms) in [("2020-01-01T06:29:30Z", 30_000), ("2020-01-01T06:30:00Z", 60_000)] {
        let mut holder = restored_diagnostics::observation();
        holder.key.session.id = "62".into();
        let mut waiter = named_update();
        waiter.elapsed_ms = Some(Counter::new(waited_ms));
        waiter.waiting_on_lock = Some(true);
        waiter.wait = Some(lock_of(&holder, Counter::new(waited_ms)));
        eviction::activity_in_partition(outbox, at, [waiter, holder], SourcePartition::Target).await;
        diagnose(outbox).await;
    }
}

/// A poll sees one wait. Only the hour says how much of all waiting the statement had, and it can be read again with other
/// numbers.
#[tokio::test]
async fn an_incident_about_a_wait_gets_the_waits_of_its_hour_and_a_correction_once() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    open_chain(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    let chain = answers(&seen).pop().expect("the polls opened an incident");
    assert!(chain.case.impact.shares.is_empty(), "{:?}", chain.case.impact);

    let mut told = Vec::new();
    for waited_ms in [80_000, 80_000, 90_000, 90_000] {
        held_up_hour::read_hour(&mut outbox, waited_ms).await;
        diagnose(&mut outbox).await;
        while compare(&mut outbox).await.unwrap() {}
        analyze_all(&outbox, &analysis).await;
        let of_the_chain = |answer: &DerivedIncident| answer.entry.episode_id == chain.entry.episode_id;
        let last = answers(&seen).into_iter().rfind(of_the_chain).unwrap();
        assert_eq!(last.case.impact.score, chain.case.impact.score, "the hour doesn't say how bad it was");
        let own: Vec<_> = last.case.impact.shares.iter().map(|share| share.own).collect();
        told.push((last.entry.revision.get() - chain.entry.revision.get(), own));
    }
    assert_eq!(told, [(1, vec![80_000.0]), (1, vec![80_000.0]), (2, vec![90_000.0]), (2, vec![90_000.0])]);
}

#[tokio::test]
async fn an_answer_that_the_history_refuses_leaves_the_incident_as_it_was() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    open_incident(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    let before = answers(&seen);
    read_hour(&mut outbox).await;
    diagnose(&mut outbox).await;
    let refused = before.last().unwrap().entry.episode_id.clone();
    let refuse = || {
        |files: &mut crate::collector::outbox::Files| {
            files.planted = Some(Box::new(move |change| change.episode.id == refused));
            Ok(())
        }
    };
    outbox.files.run(refuse).await.unwrap();
    assert!(compare(&mut outbox).await.unwrap(), "the collector goes on");
    assert!(!compare(&mut outbox).await.unwrap(), "it isn't tried again");
    analyze_all(&outbox, &analysis).await;
    assert_eq!(answers(&seen), before);
}

#[tokio::test]
async fn a_read_that_always_fails_is_given_up_and_the_next_one_has_its_turn() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    open_incident(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    let before = answers(&seen);
    read_hour(&mut outbox).await;
    diagnose(&mut outbox).await;
    journal_fault(
        &outbox,
        "UPDATE diagnostic_inputs SET source_json='{}'
         WHERE observation_id IN (SELECT observation_id FROM diagnostic_later_reads)",
    )
    .await;
    for _ in 0..30 {
        while compare(&mut outbox).await.unwrap() {}
        pass(std::time::Duration::from_secs(60)).await;
    }
    assert_eq!(outbox.records().failing().given_up_in_all(Stage::LaterReads), 1);
    analyze_all(&outbox, &analysis).await;
    assert_eq!(answers(&seen), before, "it keeps what it says");

    read_hour(&mut outbox).await;
    diagnose(&mut outbox).await;
    assert!(compare(&mut outbox).await.unwrap());
    analyze_all(&outbox, &analysis).await;
    assert!(history(answers(&seen).last().unwrap()).is_some());
}

#[tokio::test]
async fn the_archive_follows_an_incident_that_gets_its_query_after_its_end() {
    let temp = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = eviction::remote_box(temp.path()).await;
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    open_incident(&mut outbox).await;
    eviction::activity(&mut outbox, "2020-01-01T06:31:00Z", None).await;
    diagnose(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    read_hour(&mut outbox).await;
    diagnose(&mut outbox).await;
    assert!(compare(&mut outbox).await.unwrap());

    // The archive refuses a revision whose predecessor it doesn't have.
    let delivery = outbox.delivery();
    while let Some(id) = delivery.next_archive(1).await.unwrap().pop() {
        let prepared = delivery.prepare(&id, contract.clone(), vec![]).await.unwrap();
        let head = store.checkpoint_head().await.unwrap();
        let archived = stage_and_commit(&store, &owner, head.as_deref(), &prepared).await.unwrap();
        delivery.mark_archived(&archived).await.unwrap();
    }
    let heads = store.diagnostic_heads(None, 2).await.unwrap().heads;
    let [head] = heads.as_slice() else { panic!("{heads:?}") };
    let restored = load_diagnostic_checkpoint(&store, head).await.unwrap();
    let known = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap().checkpoints;
    assert_eq!(std::slice::from_ref(restored.checkpoint()), known);
}
