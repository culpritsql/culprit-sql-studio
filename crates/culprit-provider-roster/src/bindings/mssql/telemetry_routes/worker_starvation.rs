//! Composed SQL Server worker-starvation source-question tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::activity::reads::held::worker_starvation::fixture as native;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::SourceState,
    error::ErrorCode,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, SourcePartition, SourceShutdown,
    TelemetryStream,
};
use {
    crate::mssql::saved,
    crate::mssql::{EngineFact, MssqlFact},
};

fn instance_resource() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
    }
}

/// The script of the question's own tests, for an adapter that knows only its own kind of error.
fn replies(edition: i64) -> Replies {
    native::replies(edition).into_iter().map(|reply| Ok(reply.unwrap())).collect()
}

fn build_question_request(description: CollectionDescription, record: TelemetryRecord) -> CollectionRequest {
    let capture = CaptureIdentity {
        observation_id: "controlled-worker-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-worker-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    assert!(description.partition_is_consistent());
    assert!(record.is_valid());
    let original =
        ExportedRecord::new_in(&description, &capture, record, roster.require(&description.target.engine()).unwrap())
            .unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&description, &digest(b"worker-original"), &original, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: description.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue),
    };
    let context = description.source_read_context().unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    assert!(focus.matches_basis(&description, &original, &execution));
    CollectionRequest {
        subject: execution.subject(),
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::upper_limits(),
    }
}

async fn database_worker_request(edition: i64, writable: bool) -> CollectionRequest {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let threadpool = replace(
        &activity_metadata_row(42),
        &[
            ("edition", Val::Int(edition)),
            ("major", Val::Int(if edition == 5 { 12 } else { 16 })),
            ("updateability", Val::Text(role.into())),
            ("wait_type", Val::Text("THREADPOOL".into())),
            ("wait_ms", Val::Int(1000)),
            ("wait_resource", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("incarnation", if edition == 5 { Val::Text("logical-guid".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical-guid".into()) } else { Val::Null }),
            (
                "replica_id",
                if edition == 5 { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            ),
        ],
    );
    let auth = replace(
        &database_context(edition),
        &[
            ("updateability", Val::Text(role.into())),
            ("incarnation", if edition == 5 { Val::Text("logical-guid".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical-guid".into()) } else { Val::Null }),
            (
                "replica_id",
                if edition == 5 { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            ),
        ],
    );
    let data = if edition == 5 {
        vec![Ok(vec![azure_platform()]), Ok(vec![auth.clone()]), Ok(vec![threadpool]), Ok(vec![auth])]
    } else {
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![auth.clone()]),
            Ok(vec![threadpool]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![auth]),
        ]
    };
    let baseline = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let (mut src, _) = source(data, &baseline, Some(1));
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(records.len(), 1);
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    build_question_request(description, records.into_iter().next().unwrap())
}

async fn shared_instance_worker_request() -> CollectionRequest {
    let denied = || Err(scripted::refusal(ErrorCode::PermissionDenied, 300));
    let clock = || {
        NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("metadata_visibility", Val::Int(0)),
        ])
    };
    let scheduler_columns = scripted::schedulers_columns();
    let schedulers_row = scripted::schedulers_row();
    let op_req = CollectionRequest {
        subject: CollectionSubject::Shared { resource: instance_resource() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut src, _) = source(
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock()]),
            denied(),
            denied(),
            denied(),
            denied(),
            denied(),
            Ok(scheduler_columns),
            Ok(vec![schedulers_row]),
            denied(),
            denied(),
            denied(),
            Ok(vec![clock()]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
        ],
        &op_req,
        Some(1),
    );
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let scheduler = records
        .into_iter()
        .find(|record| {
            matches!(record, TelemetryRecord::Operational(obs) if obs.source == culprit_mssql::read_sources::resources::SCHEDULERS.id)
        })
        .unwrap();
    build_question_request(description, scheduler)
}

async fn shared_azure_node_worker_request() -> CollectionRequest {
    // Obtain the authentic Azure Hyperscale Node member and partition from the installed binding.
    let baseline = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let (mut src, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![database_context(5)]),
            Ok(vec![activity_metadata_row(42)]),
            Ok(vec![database_context(5)]),
        ],
        &baseline,
        Some(1),
    );
    let azure = src.describe().await.unwrap();
    let _ = drain_stream(src.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let SourcePartition::InstanceLocal { member: Some(node), .. } = &azure.partition else {
        panic!("expected Azure Hyperscale Node partition")
    };
    assert_eq!(node.kind, SharedResourceKind::Node);
    let activity = azure.observation.activity().unwrap();
    let (mut desc, records) = saved::shared_worker_queue();
    desc.target = CollectionTarget::Shared(node.clone());
    desc.partition = azure.partition.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut desc.observation else { panic!() };
    snapshot.observed_from = activity.observed_from.clone();
    snapshot.observed_until = activity.observed_until.clone();
    build_question_request(desc, records.into_iter().next().unwrap())
}

pub(super) async fn question() -> (&'static str, CollectionRequest, Replies) {
    ("mssql.worker-starvation", database_worker_request(3, true).await, replies(3))
}

#[tokio::test]
async fn one_setup_is_inside_the_total_and_the_answer_needs_no_final_verification() {
    let base = database_worker_request(3, true).await;
    assert!(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector().matches(&base));
    assert!(
        !RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WorkerStarvation
        ))))
        .matches(&base)
    );
    // Both source proofs and the load check fit in seven including setup. One more dispatch also gets the SQL.
    for (total, answered) in [(8, true), (7, true), (6, false)] {
        let mut req = base.clone();
        req.budget.max_queries = total;
        let (mut source, _) = source(replies(3), &req, Some(1));
        let described = source.describe().await;
        if !answered {
            assert_eq!(CollectionStop::from_error(&described.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            continue;
        }
        let description = described.unwrap();
        assert!(description.partition_is_consistent());
        assert_eq!(source.query_count(), total - 1);
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_valid());
        let _ = export_roundtrip(&description, &format!("worker-{total}"), rows[0].clone());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), total - 1);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn shared_question_retains_the_native_member_and_readonly_database_execution_remains_distinct() {
    for shared in [false, true] {
        let req = if shared { shared_instance_worker_request().await } else { database_worker_request(3, false).await };
        let mut answers = replies(3);
        if !shared {
            for index in [2, native::TASKS, native::SERVER] {
                for row in answers[index].as_mut().unwrap() {
                    *row = replace(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
                }
            }
        }
        let (mut source, _) = source(answers, &req, Some(1));
        let description = source.describe().await.unwrap();
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlWorkerStarvation(point))),
            ..
        }) = &rows[0]
        else {
            panic!("expected worker starvation observation")
        };
        assert_eq!(matches!(description.target, CollectionTarget::Shared(_)), shared);
        assert_eq!(point.context.database_writable, if shared { None } else { Some(false) });
        export_roundtrip(&description, "worker-context", rows[0].clone());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn construction_with_setup_only_refuses_without_native_open_and_broad_snapshot_cannot_activate_the_question() {
    let mut req = database_worker_request(3, true).await;
    req.budget.max_queries = 1;
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    let Err(error) = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&req)) else {
        panic!("expected setup-only QueryLimit")
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert!(trace.calls().is_empty());
    assert_eq!(trace.close_count(), 0);

    req.budget = CollectionBudget::default();
    req.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::WorkerStarvation,
    )));
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&req)).is_err());
    assert!(trace.calls().is_empty());
    assert_eq!(trace.close_count(), 0);
}

#[tokio::test]
async fn capped_native_rosters_stay_partial_and_azure_asks_once_more_which_server_it_is() {
    let mut req = database_worker_request(3, true).await;
    req.budget.max_snapshot_rows = 2;
    let mut answers = replies(3);
    answers[native::TASKS] = Ok(vec![native::row(3); 2]);
    let (mut source, _) = source(answers, &req, Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Partial);
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlWorkerStarvation(point))),
        ..
    }) = &records[0]
    else {
        panic!("expected worker starvation observation")
    };
    assert!(point.tasks_limited);
    assert_eq!(point.tasks.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    for shared in [false, true] {
        let req =
            if shared { shared_azure_node_worker_request().await } else { database_worker_request(5, true).await };
        let (mut source, _) = self::source(replies(5), &req, Some(1));
        source.describe().await.unwrap();
        assert_eq!(source.query_count(), 6);
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
