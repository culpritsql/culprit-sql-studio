use super::fixture::{MSSQL_AGENT_HISTORY_SOURCE, azure, context_row, history_row, job_row, layout_rows, replies};
use super::*;
use crate::agent_jobs::reads::MAX_SOURCE_QUERIES;
use crate::agent_jobs::{MssqlAgentAvailability, MssqlAgentMetadataRecheck, MssqlAgentObject};
use crate::instance::fixture::{epoch, metadata};
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{Val, integer, replace, text};
use crate::scan::areas::jobs::collect_from;
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{ErrorCode, SourceState};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown};

mod permissions;

const MSSQL_AGENT_CONTEXT_SOURCE: &str = crate::sources::AGENT_CONTEXT.name;
const MSSQL_AGENT_JOBS_SOURCE: &str = crate::sources::AGENT_JOBS.name;
const MSSQL_AGENT_STEPS_SOURCE: &str = crate::sources::AGENT_STEPS.name;
#[tokio::test]
async fn azure_sql_never_dispatches_msdb_and_express_retains_a_truthful_not_applicable_profile() {
    let mut io = FakeRead::new(azure());
    let read = capture(
        &mut io,
        ReadSubject::Selected(&CollectionSubject::Database),
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(read.sources.iter().all(|source| source.state == SourceState::NotApplicable));
    assert!(read.observations.is_empty());
    assert_eq!(io.queries(), 4);
    assert!(io.calls.iter().all(|call| !call.sql.to_ascii_lowercase().contains("msdb")));
    let express = replace(&metadata(), &[("edition", Val::Int(4))]);
    let mut io =
        FakeRead::new(vec![Ok(vec![express.clone()]), Ok(vec![epoch(100)]), Ok(vec![express]), Ok(vec![epoch(100)])]);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 4);
    assert_eq!(read.metadata.availability, MssqlAgentAvailability::NotApplicable);
    assert!(read.observations.is_empty());
    assert!(io.calls.iter().all(|call| !call.sql.contains("msdb")));
}
#[tokio::test]
async fn denied_capability_and_missing_columns_never_become_healthy_empty_or_exception_fallback_reads() {
    let denied = layout_rows()
        .iter()
        .map(|row| {
            replace(
                row,
                &[("object_select", Val::Int(0)), ("service_visibility", Val::Int(0)), ("is_sysadmin", Val::Int(0))],
            )
        })
        .collect::<Vec<_>>();
    let mut io = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![instance_pressure_row()]),
        Ok(denied.clone()),
        Ok(vec![instance_pressure_row()]),
        Ok(denied),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
    ]);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 8);
    assert!(read.sources.iter().all(
        |source| source.state == SourceState::Unavailable && source.error_code == Some(ErrorCode::PermissionDenied)
    ));
    assert!(read.observations.is_empty());
    let mut rows = layout_rows();
    let index = rows.iter().position(|row| text(row, "column_name").unwrap() == "run_requested_source").unwrap();
    rows[index] = replace(&rows[index], &[("native_type", Val::Null), ("native_nullable", Val::Null)]);
    let mut replies = replies();
    replies[3] = Ok(rows.clone());
    replies[9] = Ok(rows);
    let mut io = FakeRead::new(replies);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(!read.metadata.available(MssqlAgentObject::Activity));
    assert!(!io.calls[6].sql.contains("sysjobactivity"));
    assert_eq!(io.queries(), 13);
}
#[tokio::test]
async fn native_null_status_bounded_retained_history_and_final_layout_change_remain_raw_and_partial() {
    let mut inputs = replies();
    let context = replace(&context_row(), &[("service_status", Val::Null)]);
    inputs[5] = Ok(vec![context.clone()]);
    inputs[10] = Ok(vec![context]);
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(
        read.observations
            .iter()
            .filter_map(|row| {
                if let crate::agent_jobs::AgentRow::Context(point) = &row.row { Some(point) } else { None }
            })
            .all(|point| point.services[0].status.is_none())
    );
    let mut inputs = replies();
    let changed = layout_rows().iter().map(|row| replace(row, &[("object_id", Val::Int(999))])).collect();
    inputs[9] = Ok(changed);
    assert!(inputs.remove(10).is_ok(), "omit the scripted payload read for the denied source");
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.recheck, MssqlAgentMetadataRecheck::Changed);
    assert_eq!(io.queries(), 12);
    assert!(read.sources.iter().all(|source| !source.complete_scope));
}
#[tokio::test]
async fn terminal_failures_stop_without_followup_and_close_uncertainty_withholds_positive_scan_rows() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::RowLimit,
        CollectionStop::ByteLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut inputs = replies();
        inputs[6] = Err(ReadError::Stopped(stop));
        inputs.truncate(7);
        let mut io = FakeRead::new(inputs);
        let (read, coverage) =
            collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
        assert!(read.is_none());
        assert_eq!(io.queries(), 7, "{stop:?}");
        assert_eq!(io.closed, 1);
        assert!(coverage.outcomes().iter().all(|source| source.state == SourceState::Unavailable));
    }
    let mut io = FakeRead::new(replies());
    io.shutdown = SourceShutdown::Unconfirmed;
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.closed, 1);
    let mut io = FakeRead::new(replies()).with_query_limit(7);
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.queries(), 7);
    assert_eq!(io.closed, 1);
}
#[tokio::test]
async fn changed_instance_epoch_duplicate_history_and_wrong_agent_session_never_publish_rebound_facts() {
    for change in ["epoch", "instance", "duplicate", "activity-session"] {
        let mut inputs = replies();
        match change {
            "epoch" => inputs[12] = Ok(vec![epoch(101)]),
            "instance" => {
                inputs[11] = Ok(vec![replace(&metadata(), &[("machine_name", Val::Text("different".into()))])])
            }
            "duplicate" => inputs[8] = Ok(vec![history_row(), history_row()]),
            _ => {
                let job = replace(&job_row(), &[("activity_session_id", Val::Int(8))]);
                inputs[6] = Ok(vec![job]);
            }
        }
        let mut io = FakeRead::new(inputs);
        let result = capture(
            &mut io,
            ReadSubject::Connected,
            &bounded_budget(&CollectionBudget::upper_limits()),
            "fixture.invalid",
            1433,
        )
        .await;
        assert!(result.is_err(), "{change}");
    }
}

#[tokio::test]
async fn permission_failure_of_one_native_family_preserves_other_facts_and_never_retries_the_family() {
    let mut inputs = replies();
    inputs[6] = Err(refusal(ErrorCode::PermissionDenied, 229));
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 13);
    let outcome = read.sources.iter().find(|source| source.source == MSSQL_AGENT_JOBS_SOURCE).unwrap();
    assert_eq!(outcome.state, SourceState::Unavailable);
    let table = culprit_model::SourceFailure::missing(&["SELECT ON msdb.dbo.sysjobs"]);
    assert_eq!(outcome.failure(), Some(table), "only what this family reads");
    assert_eq!(outcome.records, 0);
    assert!(read.observations.iter().any(|row| matches!(row.row, crate::agent_jobs::AgentRow::History(_))));
}
#[tokio::test]
async fn bounded_history_tail_uses_one_overflow_witness_and_retains_the_original_admitted_limit() {
    let mut inputs = replies();
    inputs[8] = Ok((1..=257).map(|id| replace(&history_row(), &[("instance_id", Val::Int(id))])).collect());
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.history_limit, 256);
    let history = read.sources.iter().find(|source| source.source == MSSQL_AGENT_HISTORY_SOURCE).unwrap();
    assert_eq!(history.records, 256);
    assert!(!history.complete_scope);
    assert_eq!(io.calls[8].limit, 257);
    assert_eq!(io.queries(), 13);
}
#[tokio::test]
async fn native_system_object_ids_keep_their_signed_identity_and_incomplete_metadata_does_not_promote_visibility() {
    let mut inputs = replies();
    let native = layout_rows()
        .iter()
        .map(|row| {
            if integer(row, "kind").unwrap() == 5 {
                replace(row, &[("object_id", Val::Int(-100))])
            } else {
                row.clone()
            }
        })
        .collect::<Vec<_>>();
    inputs[3] = Ok(native.clone());
    inputs[9] = Ok(native);
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.capability(MssqlAgentObject::Services).unwrap().object_id.as_deref(), Some("-100"));
    let mut inputs = replies();
    inputs[9] = Err(refusal(ErrorCode::PermissionDenied, 229));
    assert!(inputs.remove(10).is_ok(), "omit the scripted payload read for the denied source");
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(matches!(
        read.metadata.recheck,
        MssqlAgentMetadataRecheck::Unavailable { error_code: ErrorCode::PermissionDenied }
    ));
    assert!(read.sources.iter().all(|source| !source.complete_scope));
    assert_eq!(io.queries(), 12);
}

#[tokio::test]
async fn both_instance_resource_checkpoints_fail_closed_without_dispatching_agent_payload_or_retrying() {
    assert_eq!(bounded_budget(&CollectionBudget::upper_limits()).max_queries, 13);
    for index in [2usize, 4] {
        for stop in [
            CollectionStop::Pressure,
            CollectionStop::PressureUnavailable,
            CollectionStop::Cancelled,
            CollectionStop::TimedOut,
        ] {
            let mut inputs = replies();
            inputs[index] = Err(ReadError::Stopped(stop));
            inputs.truncate(index + 1);
            let mut io = FakeRead::new(inputs);
            let (read, _) =
                collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433)
                    .await;
            assert!(read.is_none());
            assert_eq!(io.queries() as usize, index + 1);
            assert_eq!(io.closed, 1);
            assert!(io.calls.iter().all(|call| !call.sql.contains("FROM msdb.dbo.sysjob")));
        }
        let mut inputs = replies();
        inputs[index] = Ok(vec![]);
        inputs.truncate(index + 1);
        let mut io = FakeRead::new(inputs);
        let error = capture(
            &mut io,
            ReadSubject::Connected,
            &bounded_budget(&CollectionBudget::upper_limits()),
            "fixture.invalid",
            1433,
        )
        .await
        .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::PressureUnavailable);
        assert_eq!(io.queries() as usize, index + 1);
    }
    let mut io = FakeRead::new(replies()).with_query_limit(12);
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.queries(), 12);
    assert_eq!(io.closed, 1);
}

#[tokio::test]
async fn empty_agent_tables_preserve_the_two_native_context_points_and_partial_retained_history() {
    let mut inputs = replies();
    for index in [6, 7, 8] {
        inputs[index] = Ok(vec![]);
    }
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.observations.len(), 2);
    assert!(read.observations.iter().all(|row| matches!(row.row, crate::agent_jobs::AgentRow::Context(_))));
    for source in &read.sources {
        let (state, complete_scope, records) = match source.source.as_str() {
            MSSQL_AGENT_CONTEXT_SOURCE => (SourceState::Collected, true, 2),
            MSSQL_AGENT_HISTORY_SOURCE => (SourceState::Partial, false, 0),
            MSSQL_AGENT_JOBS_SOURCE | MSSQL_AGENT_STEPS_SOURCE => (SourceState::Empty, true, 0),
            _ => panic!("unexpected Agent source"),
        };
        assert_eq!((source.state, source.complete_scope, source.records), (state, complete_scope, records));
    }
    assert_eq!(io.queries(), MAX_SOURCE_QUERIES);
    assert_eq!(io.close().await, SourceShutdown::Quiescent);
}
