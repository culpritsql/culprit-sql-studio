//! Which grants the report takes, and in which order it shows them.
use crate::request_work::memory::{
    ExecutionGrantObservation, ExecutionGrantQueue, ExecutionGrantState, RequestGrantAssociation,
    report::{qualified_participants, render_participants},
};
use culprit_model::{
    Counter, DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceId, SourceOutcome,
    SourceState, t,
};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_protocol::{NativeReadContext, SourcePartition};

fn shop_context() -> NativeReadContext {
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("host"),
        native: NativeIdentity::new("instance"),
    };
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("epoch-1".into()) },
        observed_from: "2020-01-01T08:00:00Z".into(),
        observed_until: "2020-01-01T08:02:00Z".into(),
        database_writable: Some(true),
    }
}

fn source() -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse("current-request-memory").unwrap(),
        state: SourceState::Collected,
        reason: None,
    }
}

fn grant(id: &str, state: ExecutionGrantState) -> ExecutionGrantObservation<crate::activity::MssqlActivityPoint> {
    ExecutionGrantObservation {
        source: "current-request-memory".into(),
        identity: NativeIdentity::new(id).qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
        observed_at: "2020-01-01T08:01:00Z".into(),
        state,
        scope: None,
        resource: None,
        request: None,
        request_association: RequestGrantAssociation::MissingRequest,
        statement_relationship: GrantStatementRelationship::Unresolved,
        requested_without_offset: "2020-01-01T10:00:00.003".into(),
        granted_without_offset: (state == ExecutionGrantState::Granted).then_some("2020-01-01T10:00:00.006".into()),
        requested_kibibytes: Some(Counter::new(2048)),
        granted_kibibytes: (state == ExecutionGrantState::Granted).then_some(Counter::new(1024)),
        required_kibibytes: None,
        used_kibibytes: Some(Counter::new(0)),
        maximum_used_kibibytes: None,
        ideal_kibibytes: None,
        wait_ms: None,
        timeout_seconds: None,
        degree_of_parallelism: None,
        reserved_workers: None,
        used_workers: None,
        maximum_used_workers: None,
        workload_group: None,
        queue: ExecutionGrantQueue {
            identity: None,
            position: (state == ExecutionGrantState::Waiting).then_some(Counter::new(2)),
            next_candidate: (state == ExecutionGrantState::Waiting).then_some(true),
            small: (state == ExecutionGrantState::Waiting).then_some(false),
        },
        resource_observation: None,
        workload_group_tempdb: None,
        native_properties: Default::default(),
        available_columns: vec![],
        native_null_columns: vec![],
    }
}

#[test]
fn renders_waiting_before_granted_with_queue_and_source_limitations() {
    let ctx = shop_context();
    let granted = grant("1", ExecutionGrantState::Granted);
    let waiting = grant("2", ExecutionGrantState::Waiting);
    let source = source();
    let obs = [&granted, &waiting];
    let cases = qualified_participants(&ctx, &obs, Some(&source)).unwrap();
    let presentation = render_participants(&ctx, &obs, cases, Some(&source));
    assert_eq!(presentation.entries.len(), 2);
    assert_eq!(presentation.entries[0].observation_identity.id, "2");
    assert!(presentation.entries[0].explanation.contains(&t!("view.request_memory.queue.next")));
    assert!(presentation.limitations.iter().any(|text| text == &t!("view.request_memory.limit.unowned")));
}

#[test]
fn of_hundreds_the_longest_wait_and_the_largest_reservation_come_first() {
    let ctx = shop_context();
    let rows: Vec<_> = (0..400_u64)
        .map(|row| {
            let state = if row % 2 == 0 { ExecutionGrantState::Granted } else { ExecutionGrantState::Waiting };
            let mut grant = grant(&row.to_string(), state);
            match state {
                ExecutionGrantState::Granted => grant.granted_kibibytes = Some(Counter::new(1_024 + row)),
                ExecutionGrantState::Waiting => grant.wait_ms = (row != 301).then_some(Counter::new(row)),
            }
            grant
        })
        .collect();
    let rows: Vec<_> = rows.iter().collect();
    let cases = qualified_participants(&ctx, &rows, Some(&source())).unwrap();
    let report = render_participants(&ctx, &rows, cases, Some(&source()));
    let named: Vec<_> = report.entries.iter().map(|entry| entry.observation_identity.id.as_str()).collect();
    assert_eq!(named.len(), 400);
    assert_eq!(named[..3], ["399", "397", "395"]);
    assert_eq!(named[199..203], ["301", "398", "396", "394"], "a wait without a length comes after the others");
}

#[test]
fn qualified_participants_enforces_mssql_generation_authority_against_unestablished_and_foreign_generations() {
    use culprit_model::{
        ActivityKey, ActivityScopeBasis, MeasurementScope, NativeActivityIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::activity::{ActivityBlockingStatus, ActivityCounters};

    let ctx = shop_context();
    let make_obs = |generation: &str| {
        let point = crate::activity::MssqlActivityPoint {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "51".into(), generation: generation.into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T08:00:30.000".into() }),
                transaction: None,
            },
            idle: false,
            blocking_status: ActivityBlockingStatus::Known,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "running".into(),
            database: Some("shop".into()),
            command: Some("SELECT".into()),
            last_request_age_ms: None,
            open_transactions: Some(0),
            elapsed_ms: Some(Counter::new(100)),
            transaction_age_ms: None,
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters::default()),
            wait: None,
            waiting_on_lock: None,
            query_hash: None,
            statement_identity: Some(NativeIdentity::new("stmt-1")),
            code: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: None,
            statement_maintenance: None,
            session_context: None,
        };
        ExecutionGrantObservation {
            source: "current-request-memory".into(),
            identity: NativeIdentity::new("1").qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
            observed_at: "2020-01-01T08:01:00Z".into(),
            state: ExecutionGrantState::Granted,
            scope: Some(MeasurementScope::Database),
            resource: None,
            request: Some(point),
            request_association: RequestGrantAssociation::GenerationChecked,
            statement_relationship: GrantStatementRelationship::Unresolved,
            requested_without_offset: "2020-01-01T10:00:00.003".into(),
            granted_without_offset: Some("2020-01-01T10:00:00.006".into()),
            requested_kibibytes: Some(Counter::new(2048)),
            granted_kibibytes: Some(Counter::new(1024)),
            required_kibibytes: None,
            used_kibibytes: Some(Counter::new(0)),
            maximum_used_kibibytes: None,
            ideal_kibibytes: None,
            wait_ms: None,
            timeout_seconds: None,
            degree_of_parallelism: None,
            reserved_workers: None,
            used_workers: None,
            maximum_used_workers: None,
            workload_group: None,
            queue: ExecutionGrantQueue { identity: None, position: None, next_candidate: None, small: None },
            resource_observation: None,
            workload_group_tempdb: None,
            native_properties: Default::default(),
            available_columns: vec![],
            native_null_columns: vec![],
        }
    };
    let source = source();
    for rejected in ["1900-01-01T00:00:00.0000000", "2020-01-01T11:50:00.000000Z"] {
        let obs = make_obs(rejected);
        let cases = qualified_participants(&ctx, &[&obs], Some(&source)).unwrap();
        assert!(cases[0].qualified_request().is_none(), "must reject {rejected:?}");
    }
    let established = make_obs("2020-01-01T07:00:00.1533333");
    let cases = qualified_participants(&ctx, &[&established], Some(&source)).unwrap();
    assert!(cases[0].qualified_request().is_some());
}
