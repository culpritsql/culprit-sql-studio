//! Composed request-memory explanation and focused grant participation tests routed through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_mssql_portable::reports::focus::RequestMemoryMembership;

use culprit_mssql_portable::capture::MssqlDataset;

use culprit_mssql_portable::reports::admission::GrantStatementRelationship;

use super::*;
use culprit_core::{
    analysis::request_memory::RequestMemoryEvidence,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::reports::memory_participants::MemoryParticipantMechanism;
use culprit_model::{SourceId, coverage::SourceOutcome};
use culprit_model::{coverage::SourceState, engine_access::EngineAccess, error_detail::CollectionStop};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn plain_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        budget: CollectionBudget::default(),
    }
}

fn extract_grants(records: Vec<TelemetryRecord>) -> Vec<ExecutionGrantObservation> {
    records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(Observation {
                body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))),
                ..
            }) = record
            else {
                panic!("expected execution grant record")
            };
            *grant
        })
        .collect()
}

fn mssql_access() -> EngineAccess {
    let roster = culprit_portable_roster::builtin_roster();
    EngineAccess::admitted(roster.require(&engine_ids::MSSQL).unwrap())
}

fn waiting_row() -> NativeRow {
    replace(
        &grant_row(),
        &[
            ("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(40_000)),
        ],
    )
}

#[tokio::test]
async fn bound_ungranted_native_null_and_zero_keep_distinct_granted_metrics_in_report() {
    for (native_amount, expected) in [(Val::Null, None), (Val::Int(0), Some(Counter::new(0)))] {
        let native =
            replace(&waiting_row(), &[("grant_granted_memory_kb", native_amount), ("grant_used_memory_kb", Val::Null)]);
        let request = plain_request();
        let (mut captured, trace) = source(grant_replies(vec![native], true), &request, None);
        let description = captured.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(captured.query_count(), 6);
        assert_eq!(captured.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);

        let grants = extract_grants(records);
        let [grant] = grants.as_slice() else { panic!("one decoded native waiter") };
        assert_eq!(grant.granted_kibibytes, expected);
        let original = grant.clone();
        let context = description.snapshot_read_context().unwrap();
        let report = RequestMemoryEvidence { context: &context, observations: &[grant] }
            .explain_in(None, mssql_access())
            .unwrap();
        let [entry] = report.entries.as_slice() else { panic!("one explained waiter") };
        assert_eq!(entry.qualified_request.as_ref(), grant.request.as_ref().map(|request| &request.key));
        assert_eq!(entry.observation_identity, grant.identity);
        assert!(entry.explanation.contains(&culprit_model::t!("view.request_memory.waiting.explanation")));
        let known_zero_granted = culprit_model::t!("view.request_memory.metric.granted", n = "0");
        assert_eq!(entry.explanation.contains(&known_zero_granted), expected == Some(Counter::new(0)));
        assert_eq!(grant, &original, "rendering never normalizes native NULL into zero");
    }
}

#[tokio::test]
async fn bound_decoded_output_wait_explains_reservation_during_client_output_wait() {
    for resource_available in [true, false] {
        let mut native = replace(
            &grant_row(),
            &[
                ("wait_type", Val::Text("ASYNC_NETWORK_IO".into())),
                ("blocking_session_id", Val::Int(0)),
                ("blocker_generation", Val::Null),
            ],
        );
        if !resource_available {
            native = replace(&native, &[("grant_pool_id", Val::Null)]);
        }
        let request = plain_request();
        let (mut captured, trace) = source(grant_replies(vec![native], true), &request, None);
        let description = captured.describe().await.unwrap();
        let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(captured.query_count(), 6);
        assert_eq!(captured.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);

        let grants = extract_grants(records);
        let [grant] = grants.as_slice() else { panic!("one output-wait grant") };
        let original = grant.clone();
        let context = description.snapshot_read_context().unwrap();
        let report = RequestMemoryEvidence { context: &context, observations: &[grant] }
            .explain_in(None, mssql_access())
            .unwrap();
        let entry = &report.entries[0];
        assert_eq!(entry.qualified_request.as_ref(), grant.request.as_ref().map(|request| &request.key));
        assert_eq!(entry.mechanism, Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait));
        assert_eq!(entry.grant_admission.is_some(), resource_available);
        assert_eq!(
            grant.request.as_ref().unwrap().wait.as_ref().unwrap().native_type.as_deref(),
            Some("ASYNC_NETWORK_IO")
        );
        assert_eq!(grant, &original);
    }
}

#[tokio::test]
async fn bound_native_shortfall_accepts_composed_reservation_advice_without_losing_limits() {
    let holder = replace(
        &grant_row(),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("grant_requested_memory_kb", Val::Int(181_304)),
            ("grant_required_memory_kb", Val::Int(512)),
            ("grant_granted_memory_kb", Val::Int(181_304)),
            ("resource_pool_id", Val::Int(2)),
            ("resource_resource_semaphore_id", Val::Int(0)),
            ("resource_available_memory_kb", Val::Int(76_456)),
            ("resource_granted_memory_kb", Val::Int(181_304)),
            ("resource_grantee_count", Val::Int(1)),
            ("resource_waiter_count", Val::Int(1)),
        ],
    );
    let waiter = replace(
        &holder,
        &[
            ("session_id", Val::Int(43)),
            ("grant_session_id", Val::Int(43)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Int(0)),
            ("grant_is_next_candidate", Val::Int(1)),
        ],
    );
    let owner = database_context(3);
    let request = plain_request();
    let (mut captured, trace) = source(
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![owner.clone()]),
            Ok(grant_columns()),
            Ok(vec![holder, waiter]),
            Ok(vec![
                statement_details(42, "SELECT * FROM dbo.orders WHERE id=42"),
                statement_details(43, "SELECT * FROM dbo.orders WHERE id=43"),
            ]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![owner]),
        ],
        &request,
        None,
    );
    let description = captured.describe().await.unwrap();
    let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(captured.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let grants = extract_grants(records);
    let waiter = grants.iter().find(|row| row.state == ExecutionGrantState::Waiting).unwrap();
    let rows = grants.iter().collect::<Vec<_>>();
    let context = description.snapshot_read_context().unwrap();
    let report = RequestMemoryEvidence { context: &context, observations: &rows }
        .explain_in(
            Some(&SourceOutcome {
                source: SourceId::parse(&waiter.source).expect("valid source identifier"),
                state: SourceState::Collected,
                reason: None,
            }),
            mssql_access(),
        )
        .unwrap();
    let entry = report.entries.iter().find(|entry| entry.observation_key == waiter.key().unwrap()).unwrap();
    assert!(entry.investigation.contains(&culprit_model::t!("view.request_memory.demand.larger_investigation")));
    assert!(entry.investigation.contains(&culprit_model::t!("view.request_memory.resource.investigation")));
    assert!(entry.explanation.contains(&culprit_model::t!("view.request_memory.resource.limit")));
}

#[tokio::test]
async fn bound_focused_memory_filters_subject_peers_unverified_absent_masked_and_row_limit() {
    let (_, focus) =
        activity_focus(waiting_row(), "original-execution-grant-wait", b"original execution-grant native manifest")
            .await;
    let make_request = |focus: ActivityRequestFocus, budget: CollectionBudget| CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            Box::new(focus),
        ),
        budget,
    };
    let default_budget =
        culprit_mssql_provider::capture_budgets::bounded("mssql.focused-request-memory", &CollectionBudget::default());

    let peer = replace(&waiting_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
    let request = make_request(focus.clone(), default_budget.clone());
    let (mut captured, _) = source(grant_replies(vec![waiting_row(), peer.clone()], true), &request, None);
    let description = captured.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(captured.query_count(), 6);
    assert_eq!(captured.close().await, SourceShutdown::Quiescent);
    let grants = extract_grants(records);
    let (_, result) = description.focused_request_memory_result().unwrap();
    assert_eq!(result.focus, focus);
    assert_eq!(result.membership, RequestMemoryMembership::Observed);
    assert_eq!(grants.len(), 2);
    assert!(result.accepts_observation(&grants[0]));
    assert_eq!(result.subject.as_ref(), Some(&grants[0].identity));
    assert_eq!(result.peers, vec![grants[1].identity.clone()]);
    assert!(!grants[1].request.as_ref().unwrap().statement.is_available());
    assert_eq!(grants[1].statement_relationship, GrantStatementRelationship::Unresolved);
    assert!(result.matches_observations(&grants));

    for changes in [
        vec![("request_generation", Val::Text("2020-01-01T07:58:02".into()))],
        vec![("statement_start", Val::Int(2))],
        vec![("grant_sql_handle", Val::Null)],
    ] {
        let (mut captured, _) = source(grant_replies(vec![replace(&waiting_row(), &changes)], false), &request, None);
        let description = captured.describe().await.unwrap();
        let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(captured.query_count(), 5, "no SQL detail read for an unqualified replacement");
        assert_eq!(captured.close().await, SourceShutdown::Quiescent);
        let (_, result) = description.focused_request_memory_result().unwrap();
        assert_eq!(result.membership, RequestMemoryMembership::Unverified);
        assert!(records.is_empty());
    }

    let (mut captured, _) = source(grant_replies(vec![peer.clone()], false), &request, None);
    let description = captured.describe().await.unwrap();
    let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(captured.query_count(), 5);
    assert_eq!(captured.close().await, SourceShutdown::Quiescent);
    let (_, result) = description.focused_request_memory_result().unwrap();
    assert_eq!(result.membership, RequestMemoryMembership::NotObserved);
    assert!(records.is_empty());

    for masked in [false, true] {
        let original = if masked { replace(&waiting_row(), &[("grant_pool_id", Val::Null)]) } else { waiting_row() };
        let other_resource = replace(
            &peer,
            &[("session_id", Val::Int(44)), ("grant_session_id", Val::Int(44)), ("grant_semaphore_id", Val::Int(1))],
        );
        let changed = replace(
            &peer,
            &[("session_id", Val::Int(45)), ("grant_session_id", Val::Int(45)), ("grant_sql_handle", Val::Null)],
        );
        let foreign = replace(
            &peer,
            &[("session_id", Val::Int(46)), ("grant_session_id", Val::Int(46)), ("scope_basis", Val::Int(5))],
        );
        let (mut captured, _) =
            source(grant_replies(vec![original, peer.clone(), other_resource, changed, foreign], true), &request, None);
        let description = captured.describe().await.unwrap();
        let records = drain_stream(captured.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(captured.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(captured.query_count(), 6);
        assert_eq!(captured.close().await, SourceShutdown::Quiescent);
        let (snapshot, result) = description.focused_request_memory_result().unwrap();
        let grants = extract_grants(records);
        assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        assert_eq!(grants.len(), if masked { 1 } else { 2 });
        assert_eq!(result.peers.len(), usize::from(!masked));
        assert_eq!(result.resource.is_none(), masked);
        assert!(result.matches_observations(&grants));
    }

    let one_row_request = make_request(focus.clone(), CollectionBudget { max_snapshot_rows: 1, ..default_budget });
    let (mut overflow, _) = source(grant_replies(vec![waiting_row(), peer], false), &one_row_request, None);
    assert_eq!(CollectionStop::from_error(&overflow.describe().await.unwrap_err()), CollectionStop::RowLimit);
    assert_eq!(overflow.query_count(), 4);
    assert_eq!(overflow.close().await, SourceShutdown::Quiescent);

    let changed_owner = replace(
        &database_context(5),
        &[("physical_incarnation", Val::Text("different-native-database-generation".into()))],
    );
    let (mut wrong, _) = source(vec![Ok(vec![azure_platform()]), Ok(vec![changed_owner])], &request, None);
    assert_eq!(CollectionStop::from_error(&wrong.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(wrong.query_count(), 2);
    assert_eq!(wrong.close().await, SourceShutdown::Quiescent);

    let mut unknown_role = focus;
    unknown_role.database_writable = None;
    let unknown_request = make_request(unknown_role, CollectionBudget::default());
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&unknown_request)).is_err());
    assert!(trace.calls().is_empty());
}
