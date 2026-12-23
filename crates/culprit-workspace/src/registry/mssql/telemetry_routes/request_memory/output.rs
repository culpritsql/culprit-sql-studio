use super::*;
use culprit_core::facts::mssql::CaptureBinding;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::Counter;
use culprit_model::{coverage::SourceState, error_detail::CollectionStop};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_provider::GrantRequest;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

fn output_row() -> NativeRow {
    replace(&grant_row(), &[("wait_type", Val::Text("ASYNC_NETWORK_IO".into())), ("blocking_session_id", Val::Int(0))])
}

async fn output_request() -> CollectionRequest {
    let (original, native) =
        activity_focus(output_row(), "native-output-original", b"native-output-original-manifest").await;
    let execution = SourceReadExecutionScope::from_context(
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        &original.activity_read_context().unwrap(),
    )
    .unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(native.parent.clone()),
        target: native.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait {
            request: Box::new(native),
        }),
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: culprit_mssql_provider::capture_budgets::bounded(
            "mssql.focused-request-memory",
            &CollectionBudget::default(),
        ),
    };
    request.validate().unwrap();
    request
}

pub(in crate::registry::mssql::telemetry_routes) async fn question() -> (&'static str, CollectionRequest, Replies) {
    ("mssql.current-request-memory", output_request().await, grant_replies(vec![output_row()], true))
}

#[tokio::test]
async fn output_question_reuses_exact_native_memory_rows_queries_scopes_and_original_close_without_a_second_census() {
    let request = output_request().await;
    let (mut source, _) = source(grant_replies(vec![output_row()], true), &request, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert_eq!(description.partition, SourcePartition::Target);
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
        &description.observation
    else {
        panic!("expected source-read snapshot observation")
    };
    let execution = &header.execution;
    assert!(execution.has_qualified_local_owner());
    assert_eq!(snapshot.records, 1);
    assert_eq!(source.query_count(), 5);
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    let exported = export_roundtrip(&description, "output-source", records[0].clone());
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))),
        ..
    }) = &exported.record
    else {
        panic!("expected execution grant")
    };
    assert_eq!(grant.request.as_ref().unwrap().wait.as_ref().unwrap().native_type.as_deref(), Some("ASYNC_NETWORK_IO"));
    assert_eq!(grant.granted_kibibytes, Some(Counter::new(65_536)));
    assert!(grant.request.as_ref().unwrap().client.is_some());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn foreign_execution_stops_before_layout_or_grants_and_a_final_clock_or_member_change_cannot_verify() {
    let mut request = output_request().await;
    let CollectionSelection::SourceRead { execution, .. } = &mut request.selection else {
        panic!("expected source-read selection")
    };
    let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!("expected local execution scope") };
    scope.database_writable = false;
    assert!(GrantRequest::prepare(&request).is_err());

    let request = output_request().await;
    let mut replies = grant_replies(vec![output_row()], true);
    replies[1] = Ok(vec![replace(&database_context(5), &[("updateability", Val::Text("READ_ONLY".into()))])]);
    let (mut wrong, _) = source(replies, &request, None);
    assert!(wrong.describe().await.is_err());
    assert_eq!(wrong.query_count(), 2);
    assert_eq!(wrong.close().await, SourceShutdown::Quiescent);
    for (change, expected_stop) in [
        (("physical_incarnation", Val::Text("another-member".into())), None),
        (("observed_at", Val::Text("2019-01-01T06:00:00Z".into())), Some(CollectionStop::InvalidPage)),
    ] {
        let request = output_request().await;
        let mut native = grant_replies(vec![output_row()], true);
        *native.last_mut().unwrap() = Ok(vec![replace(&database_context(5), &[change])]);
        let (mut changed, _) = source(native, &request, None);
        changed.describe().await.unwrap();
        changed.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
        let completion = changed.finish().await;
        match expected_stop {
            Some(stop) => assert_eq!(CollectionStop::from_error(&completion.unwrap_err()), stop),
            None => assert_eq!(completion.unwrap(), SourceCompletion::Changed),
        }
        assert_eq!(changed.query_count(), 6);
        assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn every_failed_native_phase_stops_followups_and_preserves_unconfirmed_retirement_without_a_reconnect() {
    let request = output_request().await;
    for index in 0..6 {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            let mut native = grant_replies(vec![output_row()], true);
            native[index] = Err(ScriptError::Stopped(stop));
            let (mut source, trace) = source(native, &request, None);
            if stop == CollectionStop::CancellationUnconfirmed {
                trace.unconfirmed_shutdown();
            }
            let result = source.describe().await;
            if index == 5 {
                result.unwrap();
                source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
                assert!(source.finish().await.is_err());
            } else {
                assert!(result.is_err());
            }
            assert_eq!(source.query_count(), index as u32 + 1, "phase {index} {stop:?}");
            assert_eq!(
                source.close().await,
                if stop == CollectionStop::CancellationUnconfirmed {
                    SourceShutdown::Unconfirmed
                } else {
                    SourceShutdown::Quiescent
                }
            );
            assert!(source.describe().await.is_err());
            assert_eq!(source.query_count(), index as u32 + 1);
        }
    }
}

#[tokio::test]
async fn changed_request_or_a_missing_subject_has_no_detail_read_and_scalar_long_running_cannot_construct_the_question()
{
    let request = output_request().await;
    let changed = replace(&output_row(), &[("request_generation", Val::Text("2020-01-01T07:58:02".into()))]);
    let (mut source, _) = source(grant_replies(vec![changed], false), &request, None);
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().records, 0);
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { records, next_cursor: None } if records.is_empty()
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut scalar = request;
    let CollectionSelection::SourceRead { focus, .. } = &mut scalar.selection else {
        panic!("expected source-read selection")
    };
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
        &mut focus.prerequisite
    else {
        panic!("expected output wait prerequisite")
    };
    request.original.wait = None;
    request.original.elapsed_ms = Some(Counter::new(999_999_999));
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&scalar)).is_err());
}

#[tokio::test]
async fn native_partial_coverage_survives_the_installed_output_route() {
    let request = output_request().await;
    let foreign = replace(
        &output_row(),
        &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43)), ("grant_sql_handle", Val::Null)],
    );
    let (mut source, _) = source(grant_replies(vec![output_row(), foreign], true), &request, None);
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Partial);
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    assert_eq!(records.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
