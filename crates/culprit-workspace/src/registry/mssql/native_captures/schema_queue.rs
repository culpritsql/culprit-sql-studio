//! Compare the original schema-queue actors with the installed capture's selected native object.

use super::{Captured, OwnedCaptures};
use culprit_core::{blocking::*, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{
    blocking::MetadataQueueStatus,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_mssql::activity::reads::held::telemetry::participants::{
    MAX_BASELINE_READER_QUERIES, MAX_BLOCKING_READER_QUERIES, MAX_ENDED_WAIT_QUERIES,
};
use culprit_mssql_provider::native_test_support::{
    GATE_APP, OTHER_APP, PageFixture, VICTIM_APP, finish_case, receipt_directory, require_active, run_page_case,
    save_cost_receipt, unexpected,
};
use culprit_protocol::CollectionStatus;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const CASE_TIMEOUT: Duration = Duration::from_secs(60);
const FIXTURE_DISPATCH_CAP: u32 = 22;
/// The poll, the follow-up and the one after the end, each with its SET.
const SOURCE_TOTAL_CAP: u32 = MAX_BASELINE_READER_QUERIES + MAX_BLOCKING_READER_QUERIES + MAX_ENDED_WAIT_QUERIES + 3;
#[tokio::test]
#[ignore = "requires nonce-owned SQL16 edition3 loopback supervisor, seeded guard database and explicit private receipt directory; correctness only, no automatic/cost admission"]
async fn same_owned_schema_queue_excludes_the_other_object_and_ended_request() {
    Box::pin(run_page_case(|fixture| {
        Box::pin(async move {
            let cancellation = CancellationToken::new();
            let (expired, result) = finish_case(
                tokio::time::Instant::now() + CASE_TIMEOUT,
                &cancellation,
                Box::pin(prove(fixture, &cancellation)),
            )
            .await;
            result?;
            if expired {
                return Err(CollectionStop::TimedOut.error());
            }
            Ok(())
        })
    }))
    .await;
}
async fn prove(fixture: &mut PageFixture<'_>, cancellation: &CancellationToken) -> Result<()> {
    require_active(cancellation)?;
    let (object, other) = fixture.start_schema_queue(cancellation).await?;
    tokio::select! {_ = cancellation.cancelled()=>return Err(CollectionStop::Cancelled.error()),
    _ = tokio::time::sleep(Duration::from_millis(1500))=>{}}
    require_active(cancellation)?;
    if fixture.any_worker_finished() {
        return Err(unexpected());
    }
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    let original = Box::new(captures.capture(CollectionSelection::plain_activity(), cancellation).await?);
    save_observation("original", &original)?;
    let focus = focus(&original)?;
    let current = Box::new(captures.capture(CollectionSelection::focused_blocking(focus.clone()), cancellation).await?);
    save_observation("focused", &current)?;
    let report = current.with_activity_frame(|frame| {
        let rows = frame.rows().collect::<Vec<_>>();
        culprit_core::analysis::focused_blocking::explain_in_roster(
            current.source()?,
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
    })?;
    save_cost_receipt(
        &receipt_directory(),
        "mssql-schema-queue-report-observation",
        &serde_json::json!({"assertions_passed": false, "native_cost_qualified": false, "report": report}),
    )?;
    if report.metadata_queue.evidence.status != MetadataQueueStatus::Observed
        || report.metadata_queue.evidence.cascades.len() != 1
    {
        return Err(unexpected());
    }
    let case = &report.metadata_queue.evidence.cascades[0];
    let MetadataQueueResource::MssqlObject(resource) = &case.resource else {
        return Err(unexpected());
    };
    if resource.associated_entity_id != object.to_string()
        || resource.associated_entity_id == other.to_string()
        || case.requested_mode != "Sch-M"
        || case.affected.len() != 1
        || case.holders.len() != 1
        || case.affected[0].actor != focus.original.key
        || case.holders[0].actor.request.is_some()
        || case.holders[0].actor.transaction.is_none()
    {
        return Err(unexpected());
    }
    let mut applications = Vec::new();
    for row in &current.records {
        let TelemetryRecord::Activity(point) = &row.record else {
            return Err(unexpected());
        };
        applications.push(point.client.as_ref().and_then(|client| client.application.as_deref()).unwrap_or_default());
    }
    if !applications.contains(&GATE_APP) || !applications.contains(&VICTIM_APP) || applications.contains(&OTHER_APP) {
        return Err(unexpected());
    }
    if current.source()?.target.database().ok_or(unexpected())?.incarnation.is_some() {
        return Err(unexpected());
    }
    fixture.release_holder_gate().await?;
    let completed = fixture.finish_workload().await?;
    if completed.len() != 3 || completed.iter().any(|actor| actor.inserts != if actor.pattern == 1 { 100 } else { 1 }) {
        return Err(unexpected());
    }
    require_active(cancellation)?;
    let ended = Box::new(captures.capture(CollectionSelection::focused_blocking(focus), cancellation).await?);
    let Some((_, result)) = ended.source()?.observation.focused_blocking_result() else {
        return Err(unexpected());
    };
    if !matches!(result.binding, FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged)
        || result.membership != FocusedRequestMembership::NotObserved
        || !ended.records.is_empty()
    {
        return Err(unexpected());
    }
    for captured in [&original, &current, &ended] {
        captures.verify_retained(captured).await?;
        if captured.manifest.status != CollectionStatus::Complete {
            return Err(unexpected());
        }
        let metrics = captured.manifest.read_metrics.as_ref().ok_or(unexpected())?;
        if metrics.has_unconfirmed_work() || metrics.active_tasks != 0 || metrics.untracked_tasks != 0 {
            return Err(unexpected());
        }
    }
    if original.manifest.source_queries > MAX_BASELINE_READER_QUERIES
        || current.manifest.source_queries > MAX_BLOCKING_READER_QUERIES
        || ended.manifest.source_queries > MAX_ENDED_WAIT_QUERIES
    {
        return Err(unexpected());
    }
    save_cost_receipt(
        &receipt_directory(),
        "mssql-schema-queue-correctness",
        &serde_json::json!({
        "original":original.manifest,"focused":current.manifest,"ended":ended.manifest,"report":report,
        "independent_same_name_object_ids":[object,other],"actor_completions":completed.iter().map(|actor|(actor.pattern,actor.inserts)).collect::<Vec<_>>(),
        "fixture_dispatch_cap_including_setup_actor_oracle_cleanup":FIXTURE_DISPATCH_CAP,
        "source_allowance_including_SET":SOURCE_TOTAL_CAP,"combined_dispatch_cap":SOURCE_TOTAL_CAP+FIXTURE_DISPATCH_CAP,
        "body_deadline_ms":CASE_TIMEOUT.as_millis(),"native_lock_timeout_ms":20000,"actor_population":3,
        "proof":"actual reciprocal native pointer/resource/mode/transaction/actor endpoints from the production held source; canonical reopened",
        "qualification":"unqualified","native_cost_qualified":false,"automatic_admission":false,
        "limitations":"not Azure/MI/AG/readable/version/load acceptance; endpoints do not establish continuous holding or acquiring SQL"}),
    )
}
fn focus(original: &Captured) -> Result<ActivityRequestFocus> {
    let source = original.source()?;
    let native = source.observation.activity().ok_or(unexpected())?;
    if !native.coverage.complete_scope || !original.activity_context()?.has_qualified_local_owner() {
        return Err(unexpected());
    }
    for (ordinal, row) in original.records.iter().enumerate() {
        let TelemetryRecord::Activity(actor) = &row.record else {
            return Err(unexpected());
        };
        if actor.client.as_ref().and_then(|client| client.application.as_deref()) != Some(VICTIM_APP)
            || actor.waiting_on_lock != Some(true)
        {
            continue;
        }
        let focus = ActivityRequestFocus {
            parent: original.reference(ordinal)?,
            target: source.target.clone(),
            partition: source.partition.clone(),
            database_writable: native.database_writable,
            source: source.source.clone(),
            epoch: native.epoch.clone().ok_or(unexpected())?,
            original_observed_at: native.at.clone(),
            statement_identity: actor.statement_identity.clone(),
            original: actor.as_ref().clone(),
        };
        if focus.is_blocking_focus() {
            return Ok(focus);
        }
    }
    Err(unexpected())
}
fn save_observation(phase: &str, captured: &Captured) -> Result<()> {
    save_cost_receipt(
        &receipt_directory(),
        &format!("mssql-schema-queue-{phase}-observation"),
        &serde_json::json!({
            "assertions_passed": false,
            "native_cost_qualified": false,
            "phase": phase,
            "source": captured.source()?,
            "manifest": captured.manifest,
            "records": captured.records,
        }),
    )
}
#[test]
fn actual_schema_queue_body_future_has_bounded_inline_storage() {
    fn storage<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    let (bytes, output) =
        storage(|(fixture, cancel): (&'static mut PageFixture<'static>, &'static CancellationToken)| {
            prove(fixture, cancel)
        });
    assert!(bytes <= 64 * 1024, "actual schema queue body {bytes}");
    assert!(output <= 256, "actual schema queue output {output}");
}
