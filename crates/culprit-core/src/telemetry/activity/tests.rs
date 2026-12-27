use super::{
    ActivityEvidence, ActivityObservation, ActivitySessionContext, ActivityWait, DefinitionPayload,
    SessionNativeContext,
};
use crate::telemetry::CapturedActivity;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{ActivityKey, ActivityScopeBasis, Counter, NativeActivityIdentity, NativeIdentity};
use culprit_mssql::activity::session_context::{MssqlSessionContext, MssqlSessionTimeTokens};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityProgress, ActivityWaitOwner, UnknownWaitOwner,
    activity::{ActivityCounters, CodeContent, CodeIdentity, CodePhase, PreviousRequest, RequestCode},
    collector_fleet::ActivityPolicy,
};
mod session_authority;

pub(crate) fn native_session_context(row: &mut ActivityObservation, state: &str, login: &str) {
    row.key.session.generation = login.into();
    let lifecycle = MssqlSessionContext::lifecycle_from_native_state(state);
    let login_established = MssqlSessionContext::login_is_established(login, lifecycle);
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle,
        login_age_ms: login_established.then_some(Counter::new(0)),
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(MssqlSessionContext {
            native_state: state.into(),
            login_established,
            tds_protocol_version: None,
            elapsed_ms: None,
            session_database_id: None,
            session_database_name: None,
            request_database_id: None,
            times: MssqlSessionTimeTokens {
                login_without_offset: login.into(),
                last_request_start_without_offset: None,
                last_request_end_without_offset: None,
            },
            has_current_request: !row.idle,
            request_connection_id: None,
            idle_connection: None,
            request: None,
            transaction: None,
        }))),
    }));
}

#[test]
fn request_page_server_counts_keep_exact_native_bigint_and_do_not_compare_missing_or_decreased_counters() {
    let mut row = request("1");
    for count in [0, 9007199254740993, i64::MAX as u64] {
        row.request_counters.as_mut().unwrap().page_server_reads = Some(Counter::new(count));
        assert!(row.is_valid());
        let encoded = serde_json::to_value(&row).unwrap();
        assert_eq!(encoded["request_counters"]["page_server_reads"], count.to_string());
        let decoded: ActivityObservation = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.request_counters.as_ref().unwrap().page_server_reads, Some(Counter::new(count)));
        assert!(decoded.session_counters.page_server_reads.is_none());
    }
    for beyond_bigint in [i64::MAX as u64 + 1, u64::MAX] {
        row.request_counters.as_mut().unwrap().page_server_reads = Some(Counter::new(beyond_bigint));
        assert!(!row.is_valid(), "{beyond_bigint}");
    }
    let count = |value| ActivityCounters { page_server_reads: Some(Counter::new(value)), ..Default::default() };
    assert_eq!(count(9007199254740994).progress(&count(9007199254740993)), ActivityProgress::ChangedCounters);
    assert_eq!(count(9007199254740993).progress(&count(9007199254740994)), ActivityProgress::Unknown);
    assert_eq!(count(0).progress(&ActivityCounters::default()), ActivityProgress::Unknown);
    assert_eq!(count(0).progress(&count(0)), ActivityProgress::NoObservedCounterChange);
}

const MSSQL_LOGIN: &str = "2020-01-01T07:00:00.1533333";

pub(crate) fn request(id: &str) -> ActivityObservation {
    ActivityObservation {
        session_context: None,
        blocking_status: culprit_protocol::ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: id.into(), generation: MSSQL_LOGIN.into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-1".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("sample".into()),
        command: Some("SELECT".into()),
        last_request_age_ms: None,
        open_transactions: Some(0),
        elapsed_ms: Some(Counter::new(100_000)),
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters {
            cpu_ms: Some(Counter::new(0)),
            logical_reads: Some(Counter::new(0)),
            ..ActivityCounters::default()
        }),
        wait: None,
        query_hash: None,
        statement_identity: None,
        code: None,
        client: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: None,
    }
}
#[test]
fn captured_session_preserves_optional_context_and_the_original_request_evidence() {
    use culprit_mssql::request_work::participant::RequestObservation;
    let mut row = request("19");
    let bytes = serde_json::to_vec(&row).unwrap();
    let fields = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
    assert!(fields.get("session_context").is_none());
    assert!(fields.get("statement_identity").is_none());
    assert!(fields.get("statement_maintenance").is_none());
    assert_eq!(fields["request_counters"]["logical_reads"], "0");
    assert_eq!(serde_json::from_slice::<ActivityObservation>(&bytes).unwrap(), row);

    native_session_context(&mut row, "Running", MSSQL_LOGIN);
    let bytes = serde_json::to_vec(&row).unwrap();
    let restored = serde_json::from_slice::<ActivityObservation>(&bytes).unwrap();
    assert_eq!(row, restored);
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    assert!(restored.has_established_session());
    let mut connecting = restored;
    connecting.session_context.as_mut().unwrap().lifecycle = culprit_model::identity::SessionLifecycle::Connecting;
    assert!(!connecting.has_established_session());
}

fn idle(id: &str) -> ActivityObservation {
    let mut row = request(id);
    row.key.request = None;
    row.key.transaction = Some("transaction-1".into());
    row.idle = true;
    row.scope = ActivityScopeBasis::TransactionDatabase;
    row.state = "sleeping".into();
    row.open_transactions = Some(1);
    row.request_counters = None;
    row.elapsed_ms = None;
    row.transaction_age_ms = Some(Counter::new(300_000));
    row
}
fn blocked(row: &mut ActivityObservation, owners: Vec<ActivityWaitOwner>) {
    row.elapsed_ms = Some(Counter::new(1000));
    row.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        resources: None,
        native_type: Some("LCK_M_X".into()),
        elapsed_ms: Some(Counter::new(40_000)),
        owners,
    });
}
fn owner(id: &str) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: id.into(), generation: Some(MSSQL_LOGIN.into()) }
}

#[test]
fn healthy_sessions_are_not_retained_and_idle_transactions_need_real_blocking_evidence() {
    let mut healthy = request("1");
    healthy.elapsed_ms = Some(Counter::new(100));
    let evidence = ActivityEvidence::select_for_engine(
        &[healthy, idle("2")],
        &ActivityPolicy::default(),
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert!(evidence.observations.is_empty());
    assert!(evidence.conditions.is_empty());
    assert!(evidence.blocking.is_empty());
}
#[test]
fn multiple_owners_and_a_cycle_retain_bounded_context_without_recursive_growth() {
    let mut waiter = request("1");
    blocked(&mut waiter, vec![owner("2"), owner("3")]);
    let mut middle = request("2");
    blocked(&mut middle, vec![owner("1")]);
    let evidence = ActivityEvidence::select_for_engine(
        &[waiter, middle, idle("3")],
        &ActivityPolicy::default(),
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(evidence.observations.len(), 3);
    assert_eq!(evidence.blocking.len(), 3);
    assert!(evidence.blocking.iter().all(|edge| edge.owner_observed));
    assert!(evidence.conditions.values().any(|conditions| conditions == &[ActivityCondition::IdleBlocker]));
}
#[test]
fn untracked_wait_owners_and_unobserved_sessions_are_not_invented_blocker_nodes() {
    let mut waiter = request("1");
    blocked(
        &mut waiter,
        vec![ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch }],
    );
    assert!(
        ActivityEvidence::select_for_engine(
            &[waiter.clone()],
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .unwrap()
        .observations
        .is_empty()
    );
    blocked(&mut waiter, vec![owner("missing")]);
    let evidence = ActivityEvidence::select_for_engine(
        &[waiter],
        &ActivityPolicy::default(),
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(evidence.observations.len(), 1);
    assert_eq!(evidence.blocking.len(), 1);
    assert!(!evidence.blocking[0].owner_observed);
}
#[test]
fn reused_sessions_inside_a_read_and_duplicate_request_identities_invalidate_the_observation() {
    let mut first = request("1");
    // Longer than the five minutes from which a request counts.
    first.elapsed_ms = Some(Counter::new(400_000));
    let mut reused = first.clone();
    reused.key.session.generation = "2020-01-01T07:05:00.1533333".into();
    assert!(
        ActivityEvidence::select_for_engine(
            &[first.clone(), reused],
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    assert!(
        ActivityEvidence::select_for_engine(
            &[first.clone(), first.clone()],
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    let mut parallel = first.clone();
    parallel.key.request.as_mut().unwrap().id = "1".into();
    assert_eq!(
        ActivityEvidence::select_for_engine(
            &[first, parallel],
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .unwrap()
        .observations
        .len(),
        2
    );
}
#[test]
fn native_lock_wait_without_visible_owner_needs_measured_wait_duration_for_threshold_blocking() {
    let mut row = request("1");
    row.elapsed_ms = Some(Counter::new(40_000));
    row.blocking_status = ActivityBlockingStatus::Unknown;
    row.waiting_on_lock = Some(true);
    row.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("native-lock-wait".into()),
        elapsed_ms: None,
        owners: vec![],
        resources: None,
    });
    assert!(row.is_valid());
    assert!(
        row.conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL).is_empty()
    );
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(29_999));
    assert!(
        row.conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL).is_empty()
    );
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(30_000));
    assert_eq!(
        row.conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL),
        [ActivityCondition::Blocked]
    );
    assert!(
        ActivityEvidence::select_for_engine(
            &[row],
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .unwrap()
        .blocking
        .is_empty()
    );
}

#[test]
fn request_age_never_supplies_wait_duration_and_unknown_lock_measurements_stay_uncertain() {
    let mut row = request("1");
    row.elapsed_ms = Some(Counter::new(40_000));
    row.blocking_status = ActivityBlockingStatus::Unknown;
    row.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("native-wait".into()),
        elapsed_ms: None,
        owners: vec![owner("missing")],
        resources: None,
    });
    let policy = ActivityPolicy::default();
    assert!(row.conditions_for_engine(&policy, &culprit_portable_roster::engine_ids::MSSQL).is_empty());
    assert!(row.blocking_uncertain(&policy));
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(1));
    assert!(row.conditions_for_engine(&policy, &culprit_portable_roster::engine_ids::MSSQL).is_empty());
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(30_000));
    assert_eq!(
        row.conditions_for_engine(&policy, &culprit_portable_roster::engine_ids::MSSQL),
        [ActivityCondition::Blocked]
    );
    row.wait.as_mut().unwrap().owners.clear();
    assert!(
        row.conditions_for_engine(&policy, &culprit_portable_roster::engine_ids::MSSQL).is_empty(),
        "an unidentified long native wait is not a lock verdict"
    );
}

#[test]
fn what_an_idle_session_ran_last_is_masked_and_archived_as_the_one_text_of_its_row() {
    let roster = culprit_portable_roster::builtin_roster();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    let raw = || DefinitionPayload::from_redacted_text("UPDATE orders SET note = 'secret'".into());
    let mut row = request("1");
    row.key.request = None;
    row.request_counters = None;
    row.statement_identity = None;
    row.idle = true;
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let batch = RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("last batch")),
        content: CodeContent::Batch { text: raw() },
        phase: CodePhase::Unknown,
    };
    for (previous, place) in [
        (PreviousRequest::Statement { text: raw() }, "/record/data/previous/text"),
        (PreviousRequest::Code { code: batch }, "/record/data/previous/code/content/text"),
    ] {
        row.previous = Some(previous);
        assert!(row.is_valid());
        let mut masked = row.clone();
        masked.redact_for_grammar(grammar);
        let text = masked.previous.as_ref().unwrap().text().unwrap();
        assert!(
            matches!(text, DefinitionPayload::Available { text, .. } if !text.contains("secret") && text.contains("orders"))
        );
        let record = crate::telemetry::TelemetryRecord::from(masked.clone());
        let payloads: Vec<_> = record.definition_payloads().collect();
        assert_eq!(payloads.iter().map(|payload| payload.pointer.as_ref()).collect::<Vec<_>>(), [place]);
        assert_eq!(payloads[0].payload, text);
    }
}

#[test]
fn current_lock_wait_unknown_and_native_negative_are_distinct_wire_facts() {
    let mut row = request("1");
    for verdict in [None, Some(false), Some(true)] {
        row.waiting_on_lock = verdict;
        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["waiting_on_lock"], serde_json::to_value(verdict).unwrap());
        assert_eq!(serde_json::from_value::<ActivityObservation>(value).unwrap(), row);
    }
}
