//! Owned SQL Server 2022 worker-starvation native acceptance:
//! 1. Genuine `max worker threads = 128` saturation burst:
//!    - Proves diagnostic worker unavailability (`!= Complete`) on an already-warmed isolated `Pool` during full saturation.
//!    - Captures the work queues of the schedulers, and the queue of tasks without a worker as each database reads it,
//!      through `Outbox` while the burst still sends requests. Many tasks wait there, each only for a moment, so the
//!      second read in a row opens the incident.
//! 2. Ends the burst while sustained lock-waiting (`WORKER_LOCK_WAITER_APP`) and parallel
//!    (`WORKER_PARALLEL_APP`) contributors remain active -> captures `Outbox`-authenticated `SourceRead(WorkerStarvation)`
//!    (`CollectionStatus::Complete`, `SourceShutdown::Quiescent`).
//! 3. Releases the blocker gate and resets `max worker threads = 0` -> captures post-intervention `Snapshot(Operational)`
//!    (`QueueKind::WorkerTasks == "0"`) -> canonical reopen -> Gold `DerivedDiagnosis` (answered + stopped controls).

use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql::{
    operations::queues::{QueueKind, QueueSample},
    request_work::workers::WorkerContributionKind,
    resources::{
        native_fields::MssqlNativeFieldValue,
        schedulers::{MSSQL_SCHEDULER_FIELDS, MssqlSchedulerPoint},
    },
};

use super::*;
use crate::registry::mssql_server_tests::{FixtureSource, capture_request};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_model::limits::OperationGuard;
use culprit_model::{
    derived_diagnosis::DerivedAttributionStatus,
    error::{ErrorCode, Result},
    error_detail::CollectionStop,
    t,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_provider::native_test_support::{
    self, WORKER_LOCK_WAITER_APP, WORKER_PARALLEL_APP, WorkerStarvationFixture,
};
use culprit_native_collector::collector::{
    analytical::test_support::{
        fixture_capture_route,
        native_capture::{Captured, OwnedCaptures, report_failure},
    },
    outbox::CompletedCaptureBudget,
    synthesis::{SynthesisCapture, SynthesisInput, SynthesisRequest},
};
use culprit_protocol::{
    CollectionStatus, CollectionSubject, DiagnosticLifecycle,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
mod readers;

const CONNECTION: &str = "owned-worker-starvation";
const SAVED_ID: &str = "owned-worker-starvation-route";

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server with CULPRIT_MSSQL_SOURCE_TEST_PORT/PASSWORD and explicit CULPRIT_NATIVE_COST_RECEIPT_DIR"]
async fn owned_mssql_worker_starvation_burst_and_controlled_census_reach_canonical_gold_with_quiescent_settlement() {
    native_test_support::run_worker_starvation_case(|fixture, cancellation| {
        Box::pin(async move { Box::pin(prove(fixture, &cancellation)).await })
    })
    .await;
}

async fn prove(fixture: &mut WorkerStarvationFixture<'_>, cancellation: &CancellationToken) -> Result<()> {
    fixture.initialize_tables(cancellation).await.inspect_err(|error| report_failure("worker seed tables", error))?;
    let mut captures = OwnedCaptures::new()?;

    // As in the collector, a poll comes first. What it leaves behind also remembers the queue of the last read.
    let polled = CollectionSelection::plain_activity();
    let polled = Box::pin(capture_subject(&mut captures, fixture, CollectionSubject::Database, polled, cancellation))
        .await
        .inspect_err(|error| report_failure("worker activity poll", error))?;
    let policy = ActivityPolicy { blocked_after_ms: 1000, running_after_ms: Some(1000) };
    let mut checkpoint = native_mssql_output_retention::observed(&polled, &policy)?.checkpoint;

    let started = Box::pin(readers::start(fixture, cancellation))
        .await
        .inspect_err(|error| report_failure("worker starvation start", error))?;
    assert!(started.warm_open_queries > 0, "isolated diagnostic pool must already hold an open warm session");
    assert_ne!(
        started.starved_probe_status,
        CollectionStatus::Complete,
        "full 128-worker saturation must block diagnostic worker execution despite an already-open TCP connection: {started:?}"
    );

    // The burst sends requests until `drain_burst`, so these captures find a queue however long they take.
    let shared_subject = CollectionSubject::Shared { resource: started.instance.clone() };
    let op_sel = CollectionSelection::plain_snapshot(SnapshotDataset::Operational);
    // Nobody polls an instance, so these two reads alone have to open its incident.
    let (mut of_the_instance, mut queue_during_burst, mut schedulers) = (None, Vec::new(), Vec::new());
    for _ in 0..2 {
        let read =
            Box::pin(capture_subject(&mut captures, fixture, shared_subject.clone(), op_sel.clone(), cancellation))
                .await
                .inspect_err(|error| report_failure("worker scheduler burst capture", error))?;
        queue_during_burst.push(worker_queue_count(&read)?);
        of_the_instance = Some(observe_queue(&read, of_the_instance.as_ref())?.checkpoint);
        schedulers.push(read);
    }
    let of_the_instance = of_the_instance.expect("two reads");
    assert!(of_the_instance.watch.is_none(), "no poll took part");
    assert_eq!(of_the_instance.episodes.len(), 1, "one incident for all schedulers: {queue_during_burst:?}");

    let mut waiting_tasks = Vec::new();
    let (basis, (episode, focus, execution)) = loop {
        let database = CollectionSubject::Database;
        let read = Box::pin(capture_subject(&mut captures, fixture, database, op_sel.clone(), cancellation))
            .await
            .inspect_err(|error| report_failure("worker queue burst capture", error))?;
        waiting_tasks.push(tasks_without_a_worker(&read)?);
        let update = observe_queue(&read, Some(&checkpoint))?;
        if let Some(question) = worker_question(&read, &update)
            .inspect_err(|error| report_failure("worker bind original queue row", error))?
        {
            break (read, question);
        }
        assert!(waiting_tasks.len() < 2, "two reads in a row must open an incident: {waiting_tasks:?}");
        checkpoint = update.checkpoint;
    };

    Box::pin(fixture.drain_burst(cancellation))
        .await
        .inspect_err(|error| report_failure("worker burst settlement", error))?;

    let worker_subject = execution.subject();
    let worker_sel = CollectionSelection::SourceRead { focus: Box::new(focus.clone()), execution: Box::new(execution) };
    let worker_cap = Box::pin(capture_subject(&mut captures, fixture, worker_subject, worker_sel, cancellation))
        .await
        .inspect_err(|error| report_failure("worker same-request census capture", error))?;

    Box::pin(fixture.finish_all(cancellation))
        .await
        .inspect_err(|error| report_failure("worker hold release and settlement", error))?;

    let post_op = Box::pin(capture_subject(&mut captures, fixture, shared_subject, op_sel, cancellation))
        .await
        .inspect_err(|error| report_failure("worker scheduler recovery capture", error))?;
    let queue_after_recovery = worker_queue_count(&post_op)?;
    assert_eq!(
        queue_after_recovery, 0,
        "releasing the gate and resetting max worker threads must clear scheduler work_queue_count"
    );

    for cap in schedulers.iter().chain([&polled, &basis, &worker_cap, &post_op]) {
        Box::pin(captures.verify_retained(cap)).await?;
    }

    let reopened = Box::pin(reopen_all(&captures, [&basis, &worker_cap, &post_op]))
        .await
        .inspect_err(|error| report_failure("worker exact originals reopen", error))?;
    let refs = reopened.captures().collect::<Vec<_>>();
    let [r_basis, r_worker, _r_post_op] = refs.as_slice() else { panic!() };

    let answer = build_worker_answer(r_basis, r_worker, &focus)?;
    let w_orig = r_worker.verified_original()?;
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlWorkerStarvation(point),
            )),
        ..
    }) = &w_orig.records()[0].row().record
    else {
        panic!()
    };
    let report = answer.explain(point)?;
    assert!(
        answer.evidence.assigned_workers >= 3,
        "waiter + parallel contributors must be observed: {:?}",
        answer.evidence
    );
    assert!(answer.evidence.contributions.iter().any(|c| {
        c.kind == WorkerContributionKind::AssignedParallelWorkers && c.request.session == started.parallel_id
    }));
    assert!(answer.evidence.contributions.iter().any(|c| {
        c.kind == WorkerContributionKind::LockWaitingAssignedWorkers && c.request.session == started.waiter_id
    }));
    drop(w_orig);

    // Active Gold with answered WorkerStarvation census.
    let answered_ep = episode
        .clone()
        .enroll_source_read(focus.clone())?
        .transition_source_read(&focus, SourceReadStageState::Collecting)?
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::WorkerStarvation(Box::new(answer)))),
            },
        )?;
    let active_hist = history(answered_ep, 993_100).await;
    let active_gold = synthesize(&reopened, &[&active_hist], &[r_basis, r_worker])?;
    active_gold.validate()?;
    let [active_inc] = active_gold.incidents.as_slice() else { panic!() };
    assert_eq!(active_inc.case.status, DerivedAttributionStatus::Unestablished);
    let others = active_inc.others();
    assert!(
        others.iter().all(|other| other.all_roles() == [Role::Context].into()),
        "once the transient queue drains before census, sustained holders are shown and not blamed"
    );
    for name in [WORKER_PARALLEL_APP, WORKER_LOCK_WAITER_APP] {
        let is_it = |client: &ActivityClient| client.application.as_deref() == Some(name);
        assert!(others.iter().any(|other| other.client.as_ref().is_some_and(is_it)), "{name}");
    }
    assert!(active_inc.claimed().contains(report.summary.as_str()));
    assert!(active_inc.entry.reasons.iter().any(|reason| reason == &t!("view.worker_starvation.units")));

    // Stopped Gold when the diagnostic worker itself timed out during full 128-worker saturation.
    let stopped_ep = episode
        .enroll_source_read(focus.clone())?
        .transition_source_read(&focus, SourceReadStageState::Collecting)?
        .transition_source_read(
            &focus,
            SourceReadStageState::Stopped {
                issue: DiagnosticAnalysisIssue::SourceUnavailable {
                    code: Some(ErrorCode::Timeout),
                    stopped: Some(CollectionStop::TimedOut),
                },
            },
        )?;
    let stopped_hist = history(stopped_ep, 993_101).await;
    let stopped_gold = synthesize(&reopened, &[&stopped_hist], &[r_basis])?;
    stopped_gold.validate()?;
    let [stopped_inc] = stopped_gold.incidents.as_slice() else { panic!() };
    assert_eq!(stopped_inc.entry.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(stopped_inc.others().is_empty());
    assert!(
        stopped_inc
            .entry
            .reasons
            .iter()
            .any(|reason| reason == &t!("view.incident_history.source_stage", state = "stopped"))
    );
    assert!(stopped_inc.entry.reasons.iter().any(|reason| reason == &t!("view.worker_starvation.question")));

    native_test_support::save_worker_starvation_receipt(&json!({
        "warm_open_queries": started.warm_open_queries,
        "starved_probe_status": format!("{:?}", started.starved_probe_status),
        "starved_probe_shutdown": format!("{:?}", started.starved_probe_shutdown),
        "worker_queue_during_burst": queue_during_burst,
        "worker_queue_after_recovery": queue_after_recovery,
        "tasks_without_a_worker": waiting_tasks,
        "assigned_workers": report.evidence.assigned_workers,
        "observed_tasks": report.evidence.observed_tasks,
        "source_queries": [
            polled.manifest.source_queries,
            schedulers[0].manifest.source_queries,
            basis.manifest.source_queries,
            worker_cap.manifest.source_queries,
            post_op.manifest.source_queries,
        ],
        "native_cost_qualified": false,
    }))?;
    Ok(())
}

fn synthesize(
    input: &SynthesisInput,
    histories: &[&EvidenceCapture],
    captures: &[&SynthesisCapture],
) -> Result<DerivedDiagnosis> {
    let hist_origs = histories.iter().map(|h| h.verified_original()).collect::<Result<Vec<_>>>()?;
    let cap_origs = captures.iter().map(|c| c.verified_original()).collect::<Result<Vec<_>>>()?;
    let mut originals: Vec<&NativeProjection<'_>> = Vec::new();
    originals.extend(hist_origs.iter());
    originals.extend(cap_origs.iter());
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "native-worker-starvation-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )?
    .analyze_originals(&originals, input.recorded_at(), input.display(), vec![])
}

async fn capture_subject(
    captures: &mut OwnedCaptures,
    fixture: &WorkerStarvationFixture<'_>,
    subject: CollectionSubject,
    selection: CollectionSelection,
    cancellation: &CancellationToken,
) -> Result<Box<Captured>> {
    let request = capture_request(subject, selection)?;
    let factory = FixtureSource::new(&fixture.endpoint()?);
    let cap = Box::new(
        Box::pin(captures.capture_saved(
            CONNECTION,
            fixture_capture_route(SAVED_ID),
            request,
            cancellation,
            move |_| factory,
        ))
        .await?,
    );
    assert_eq!(cap.manifest.status, CollectionStatus::Complete);
    let metrics = cap.manifest.read_metrics.as_ref().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
    Ok(cap)
}

async fn reopen_all(captures: &OwnedCaptures, originals: [&Captured; 3]) -> Result<SynthesisInput> {
    let budget = CompletedCaptureBudget::default();
    let operation = OperationGuard::new(budget.timeout)?;
    let request = SynthesisRequest {
        primary: originals[0].capture_ref()?,
        context: originals[1..].iter().map(|c| c.capture_ref()).collect::<Result<Vec<_>>>()?,
        budget,
    };
    captures.delivery().with_synthesis_inputs(request, operation.handle(), (), Ok).await
}

fn worker_queue_count(op_cap: &Captured) -> Result<u64> {
    let mut saw_scheduler = false;
    let mut total = 0u64;
    for r in &op_cap.records {
        if let TelemetryRecord::Operational(culprit_core::Observation {
            source,
            body: culprit_core::ObservationBody::CounterSet(sample),
            ..
        }) = &r.record
            && source == culprit_mssql::read_sources::resources::SCHEDULERS.id
            && let Ok(point) = MssqlSchedulerPoint::from_sample(sample)
        {
            let value = |name| {
                MSSQL_SCHEDULER_FIELDS.iter().find(|field| field.name == name).and_then(|field| point.field(field).ok())
            };
            if matches!(value("status"), Some(MssqlNativeFieldValue::Observed("VISIBLE ONLINE")))
                && matches!(value("is_online"), Some(MssqlNativeFieldValue::Observed("1")))
            {
                saw_scheduler = true;
                if let Some(MssqlNativeFieldValue::Counter(count)) = value("work_queue_count") {
                    total += count;
                }
            }
        }
    }
    assert!(saw_scheduler, "Shared Operational capture must include VISIBLE ONLINE scheduler rows");
    Ok(total)
}

/// The queue as the read of one database sees it, with the tasks that no request is known of yet.
fn tasks_without_a_worker(read: &Captured) -> Result<QueueSample> {
    let queue = read.records.iter().find_map(|row| match &row.record {
        TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::Queue(queue),
                )),
            ..
        }) if queue.kind == QueueKind::WorkerTasks => Some(queue.clone()),
        _ => None,
    });
    queue.ok_or_else(|| CollectionStop::InvalidPage.error())
}

/// What the collector makes of this read after what it knew before.
fn observe_queue(read: &Captured, before: Option<&DiagnosticCheckpoint>) -> Result<DiagnosticObservationUpdate> {
    let refs = (0..read.records.len()).map(|i| read.reference(i)).collect::<Result<Vec<_>>>()?;
    let rows = read.records.iter().zip(&refs);
    let rows = rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record });
    let (rows, at) = (rows.collect::<Vec<_>>(), chrono::Utc::now().to_rfc3339());
    observe_diagnostic_original(read.source()?, &read.capture_ref()?, &rows, before, &[], &at)
}

type WorkerQuestion = (DiagnosticEpisode, SourceReadFocus, SourceReadExecutionScope);

/// The incident about the queue and what the collector asks about it. `None` if this read opened none.
fn worker_question(read: &Captured, update: &DiagnosticObservationUpdate) -> Result<Option<WorkerQuestion>> {
    let question = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    for episode in &update.checkpoint.episodes {
        let episode = episode.clone().finish_original_observation_planning()?;
        let Some(focus) = episode.source_read_focus(question)? else { continue };
        let execution =
            SourceReadExecutionScope::from_context(focus.question, &focus.original_context(read.source()?)?)?;
        return Ok(Some((episode, focus, execution)));
    }
    Ok(None)
}

fn build_worker_answer(
    basis: &SynthesisCapture,
    worker_cap: &SynthesisCapture,
    focus: &SourceReadFocus,
) -> Result<WorkerStarvationAnswer> {
    let b_orig = basis.verified_original()?;
    let b_row =
        b_orig.records().iter().find(|r| r.row().record.native_identity() == focus.basis.native_key).unwrap().row();
    let w_orig = worker_cap.verified_original()?;
    let w_ref = w_orig.reference(0)?;
    let SourceReadAnswer::Mssql(MssqlAnswer::WorkerStarvation(answer)) = focus.answer_from_originals(
        b_orig.source(),
        b_row,
        w_orig.source(),
        w_orig.original(),
        &[(&w_ref, w_orig.records()[0].row())],
    )?
    else {
        panic!("expected WorkerStarvation")
    };
    Ok(*answer)
}
