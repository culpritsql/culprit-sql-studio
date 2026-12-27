//! Retire the native blocking actors and reopen the same sealed Activity rows through Workspace.

use super::{Captured, OwnedCaptures};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{
    ActivityScopeBasis,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_mssql::activity::reads::held::telemetry::participants::{
    MAX_ENDED_WAIT_QUERIES, MAX_POLL_QUERIES, MAX_ROW_LOCK_QUERIES,
};
use culprit_mssql_provider::native_test_support::{
    PageFixture, WRITER_APPLICATIONS, finish_case, receipt_directory, require_active, run_page_case, save_cost_receipt,
    unexpected,
};
use culprit_protocol::{CollectionStatus, activity::BlockingClosureStatus};
use futures_util::FutureExt;
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

// Existing nonce fixture: admin+seed SET2, native ownership1, DB setup1, seed4, sixteen actors SET/command32,
// cleanup1, gate SET/start/release3. These actor/setup dispatches never enter a production source allowance.
const FIXTURE_DISPATCH_CAP: u32 = 44;
const SOURCE_CAPTURE_CAP: u32 = 3;
/// The poll, the follow-up and the one after the end, each with its SET.
const SOURCE_TOTAL_ALLOWANCE: u32 = MAX_POLL_QUERIES + MAX_ROW_LOCK_QUERIES + MAX_ENDED_WAIT_QUERIES + 3;
const CASE_DEADLINE: Duration = Duration::from_secs(60);

#[tokio::test]
#[ignore = "requires explicit nonce-owned SQL16 edition3 loopback fixture and fresh private receipt directory; manual source correctness, no built-in admission or native-cost claim"]
async fn the_same_owned_activity_original_drives_a_native_focused_lock_closure_and_survives_actor_retirement() {
    let cancellation = CancellationToken::new();
    let body_cancellation = cancellation.clone();
    let body = Box::pin(run_page_case(move |fixture| {
        let cancellation = body_cancellation.clone();
        Box::pin(async move { Box::pin(prove(fixture, &cancellation)).await })
    }));
    let (expired, outcome) =
        finish_case(tokio::time::Instant::now() + CASE_DEADLINE, &cancellation, AssertUnwindSafe(body).catch_unwind())
            .await;
    let saved = save_case_outcome(expired, outcome.is_ok(), cancellation.is_cancelled());
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    assert!(!expired, "late settled work cannot satisfy the native prerequisite");
    saved.expect("private native prerequisite outcome receipt");
}

async fn prove(fixture: &mut PageFixture<'_>, cancellation: &CancellationToken) -> Result<()> {
    require_active(cancellation)?;
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    fixture.start_holder_gate().await?;
    require_active(cancellation)?;
    let work = fixture.start_holder_workload().await?;
    require_active(cancellation)?;
    let original = Box::new(captures.capture(CollectionSelection::plain_activity(), cancellation).await?);
    let focus = select_original(&original)?;
    captures.verify_retained(&original).await?;
    let current = Box::new(captures.capture(CollectionSelection::focused_blocking(focus.clone()), cancellation).await?);
    let Some((_, result)) = current.source()?.observation.focused_blocking_result() else {
        return Err(unexpected());
    };
    if result.binding != FocusedRequestBinding::Matched
        || result.membership != FocusedRequestMembership::Observed
        || result.request_end != BlockingRequestState::SameStatement
        || result.closure.status != BlockingClosureStatus::Observed
    {
        return Err(unexpected());
    }
    let report = current.with_activity_frame(|frame| {
        if !frame.has_complete_owner_context(result) {
            return Err(unexpected());
        }
        let rows = frame.rows().collect::<Vec<_>>();
        culprit_core::analysis::focused_blocking::explain_in_roster(
            current.source()?,
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
    })?;
    if report.relationships.is_empty() || report.relationships.iter().any(|edge| !edge.owner_observed) {
        return Err(unexpected());
    }
    // Same retained fixture owner releases its seed lock and joins the original actors; no replacement workload.
    fixture.release_holder_gate().await?;
    let completed = fixture.finish_workload().await?;
    if completed.len() != 16 || completed.iter().any(|worker| worker.inserts == 0 || worker.inserts > 2048) {
        return Err(unexpected());
    }
    require_active(cancellation)?;
    let ended = Box::new(captures.capture(CollectionSelection::focused_blocking(focus.clone()), cancellation).await?);
    let Some((_, last)) = ended.source()?.observation.focused_blocking_result() else {
        return Err(unexpected());
    };
    if !matches!(last.binding, FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged)
        || last.membership != FocusedRequestMembership::NotObserved
        || !ended.records.is_empty()
    {
        return Err(unexpected());
    }
    let mut reader_queries = 0;
    for captured in [&original, &current, &ended] {
        captures.verify_retained(captured).await?;
        if captured.manifest.status != CollectionStatus::Complete {
            return Err(unexpected());
        }
        reader_queries += captured.manifest.source_queries;
        let metrics = captured.manifest.read_metrics.as_ref().ok_or(unexpected())?;
        if metrics.has_unconfirmed_work() || metrics.active_tasks != 0 || metrics.untracked_tasks != 0 {
            return Err(unexpected());
        }
    }
    if original.manifest.source_queries > MAX_POLL_QUERIES
        || current.manifest.source_queries > MAX_ROW_LOCK_QUERIES
        || ended.manifest.source_queries > MAX_ENDED_WAIT_QUERIES
        || reader_queries > SOURCE_TOTAL_ALLOWANCE
    {
        return Err(unexpected());
    }
    save_prerequisite_receipt(&original, &current, &ended, &focus, &report, reader_queries, work.elapsed())
}

#[tokio::test]
#[ignore = "requires the disposable loopback SQL Server page fixture"]
async fn the_original_waiter_gets_its_sql_without_a_new_blocking_observation() {
    run_page_case(|fixture| Box::pin(prove_original_sql(fixture))).await;
}

async fn prove_original_sql(fixture: &mut PageFixture<'_>) -> Result<()> {
    use culprit_core::facts::{EngineFact, MssqlFact};
    use culprit_mssql::activity::reads::held::telemetry::blocking_statements;
    let cancellation = CancellationToken::new();
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    fixture.start_holder_gate().await?;
    fixture.start_holder_workload().await?;
    let original = Box::new(captures.capture(CollectionSelection::plain_activity(), &cancellation).await?);
    let focus = select_original(&original)?;
    let chain = original.with_activity_frame(|frame| {
        Ok(culprit_checks::blocking::rest_of_the_chain(&frame.into(), &focus.original.key, None))
    })?;
    let question = MssqlDiagnosticFocus::BlockingStatements { focus: Box::new(focus.clone()), chain: chain.clone() };
    let selection = DiagnosticFocus::own(question).activity_selection().ok_or_else(unexpected)?;
    let lookup = Box::new(captures.capture(selection, &cancellation).await?);

    fixture.release_holder_gate().await?;
    fixture.finish_workload().await?;
    captures.verify_retained(&original).await?;
    captures.verify_retained(&lookup).await?;
    assert!(lookup.records.is_empty());
    assert!(
        lookup.manifest.source_queries
            <= blocking_statements::budget(&culprit_protocol::CollectionBudget::default()).max_queries
    );
    let observation = &lookup.source()?.observation;
    assert!(observation.focused_blocking_result().is_none());
    let Some(EngineFact::Mssql(MssqlFact::BlockingStatementsScope { result })) = observation.engine_scope() else {
        return Err(unexpected());
    };
    assert_eq!(result.focus, focus);
    assert_eq!(result.asked, chain);
    assert!(result.statements.answers.iter().any(|answer| answer.key == focus.original.key && answer.has_text()));
    Ok(())
}

fn save_prerequisite_receipt(
    original: &Captured,
    current: &Captured,
    ended: &Captured,
    focus: &ActivityRequestFocus,
    report: &culprit_core::BlockingReport,
    reader_queries: u32,
    elapsed: Duration,
) -> Result<()> {
    save_cost_receipt(
        &receipt_directory(),
        "mssql-manual-focused-blocking-prerequisite",
        &serde_json::json!({
            "original_manifest":original.manifest,"original_focus":focus,"focused_manifest":current.manifest,
            "ended_manifest":ended.manifest,"report":report,"originals_reverified":true,
            "source_capture_limit":SOURCE_CAPTURE_CAP,"reader_queries":reader_queries,
            "source_total_allowance_including_possible_SET":SOURCE_TOTAL_ALLOWANCE,
            "fixture_dispatch_cap_including_all_setup_and_cleanup":FIXTURE_DISPATCH_CAP,
            "combined_dispatch_cap":SOURCE_TOTAL_ALLOWANCE+FIXTURE_DISPATCH_CAP,
            "fixture_work_client_ms":elapsed.as_secs_f64()*1000.0,
            "fixture_actor_bound":"same existing16actors,4s work window,5s lock timeout,2048 inserts each maximum",
            "native_profile":"boxed SQL16 edition3 writable non-replica original local member",
            "admission":"unqualified","native_cpu_io_cost_qualified":false,"automatic_enrollment_proved":false,
            "active_cancellation_proved":false,"incident_recovery_proved":false,
            "limitations":"current native lock-owner session context; no exact owning request, lifetime continuity or other-version/Azure/MI/replica acceptance",
        }),
    )
}

fn save_case_outcome(expired: bool, settled: bool, cancelled: bool) -> Result<()> {
    save_cost_receipt(
        &receipt_directory(),
        "mssql-manual-focused-blocking-case-outcome",
        &serde_json::json!({
            "case_deadline_exceeded":expired,"body_and_existing_fixture_cleanup_completed":settled,
            "cancellation_requested":cancelled,"automatic_admission":false,"measured_native_cost":false,
            "failed_cleanup":"existing fixture logs retain its independent outcome; a panic never establishes settled cleanup",
        }),
    )
}
fn select_original(capture: &Captured) -> Result<ActivityRequestFocus> {
    let source = capture.source()?;
    let native = source.observation.activity().ok_or(unexpected())?;
    let context = capture.activity_context()?;
    if !native.coverage.complete_scope
        || !context.has_qualified_local_owner()
        || context.database_writable != Some(true)
    {
        return Err(unexpected());
    }
    for (ordinal, row) in capture.records.iter().enumerate() {
        let TelemetryRecord::Activity(original) = &row.record else { return Err(unexpected()) };
        if original.waiting_on_lock != Some(true)
            || original.scope != ActivityScopeBasis::RequestDatabase
            || !original
                .client
                .as_ref()
                .and_then(|client| client.application.as_deref())
                .is_some_and(|name| WRITER_APPLICATIONS.contains(&name))
        {
            continue;
        }
        let focus = ActivityRequestFocus {
            parent: capture.reference(ordinal)?,
            target: source.target.clone(),
            partition: source.partition.clone(),
            database_writable: context.database_writable,
            source: source.source.clone(),
            epoch: native.epoch.clone().ok_or(unexpected())?,
            original_observed_at: native.at.clone(),
            statement_identity: original.statement_identity.clone(),
            original: original.as_ref().clone(),
        };
        if focus.is_blocking_focus() {
            return Ok(focus);
        }
    }
    Err(unexpected())
}

#[test]
fn actual_owned_blocking_prerequisite_body_has_bounded_inline_storage() {
    fn storage<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> usize {
        std::mem::size_of::<F>()
    }
    let bytes = storage(|(fixture, cancellation): (&'static mut PageFixture<'static>, &'static CancellationToken)| {
        prove(fixture, cancellation)
    });
    assert!(bytes <= 64 * 1024, "actual owned native prerequisite body storage: {bytes}");
}
