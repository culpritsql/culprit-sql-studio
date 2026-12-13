//! Exercise the installed current-work read against both native actor generations and their originals.

use culprit_mssql::request_work::original::MssqlCurrentRequestPlan;

use super::{Captured, OwnedCaptures, require_readable_capture};
use culprit_core::telemetry::*;
use culprit_model::{
    ActivityScopeBasis, NativeActivityIdentity,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_model::{coverage::SourceState, error::Result};
use culprit_mssql_provider::native_test_support::{
    PageFixture, finish_case, receipt_directory, run_page_case, save_cost_receipt,
};
use culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport;
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;
use std::time::Duration;

// Existing nonce DB setup/admin+seed:8; two gate SET/control/release:6; two actor SET/identity/warm/work:8; DROP:1.
const FIXTURE_DISPATCH_CAP: u32 = 23;
const CASE_TIMEOUT: Duration = Duration::from_secs(35);

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn owned_current_request_factory_preserves_native_work_after_actors_end_or_same_label_returns() {
    Box::pin(run_page_case(|fixture| {
        Box::pin(async move {
            let cancellation = CollectionCancellation::default();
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

async fn prove(fixture: &mut PageFixture<'_>, cancellation: &CollectionCancellation) -> Result<()> {
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    let first_session = Box::pin(fixture.start_current_work(None, cancellation)).await?;
    let original = capture(&mut captures, CollectionSelection::plain_activity(), cancellation).await?;
    let focus = request_focus(&original, &first_session)?;
    let current = capture(&mut captures, selected(&focus), cancellation).await?;
    require_native_positive(&current, &focus)?;
    Box::pin(fixture.finish_current_work(cancellation)).await?;

    // A new physical login uses exactly the same SQL and label. Neither label nor SQL can heal the old focus.
    let next_session = Box::pin(fixture.start_current_work(Some(&first_session), cancellation)).await?;
    let next_original = capture(&mut captures, CollectionSelection::plain_activity(), cancellation).await?;
    let next_focus = request_focus(&next_original, &next_session)?;
    let old_lookup = capture(&mut captures, selected(&focus), cancellation).await?;
    require_no_predecessor_work(&old_lookup, &focus)?;
    let next_current = capture(&mut captures, selected(&next_focus), cancellation).await?;
    require_native_positive(&next_current, &next_focus)?;
    Box::pin(fixture.finish_current_work(cancellation)).await?;

    for original in [&original, &current, &next_original, &old_lookup, &next_current] {
        Box::pin(captures.verify_retained(original)).await?;
    }
    save_native_receipt(
        [original.as_ref(), current.as_ref(), next_original.as_ref(), old_lookup.as_ref(), next_current.as_ref()],
        first_session.id == next_session.id,
    )
}

/// Serialization and offline presentation run after every native source and actor has settled. Their temporary
/// stack storage never remains live while another native login/query is being polled.
fn save_native_receipt(captures: [&Captured; 5], session_number_reused: bool) -> Result<()> {
    let [original, current, next_original, old_lookup, next_current] = captures;
    let current_report = report(current)?;
    let old_report = report(old_lookup)?;
    assert_eq!(current_report.entries.len(), 1);
    assert!(old_report.entries.is_empty());
    let source_reader_queries = [original, current, next_original, old_lookup, next_current]
        .into_iter()
        .map(|read| read.manifest.source_queries)
        .sum::<u32>();
    let source_total_allowance = [original, current, next_original, old_lookup, next_current]
        .into_iter()
        .map(|read| read.manifest.request.budget.max_queries)
        .sum::<u32>();
    save_cost_receipt(
        &receipt_directory(),
        "current-request-work-original-native",
        &json!({
            "original": {"manifest":original.manifest,"records":original.records},
            "current": {"manifest":current.manifest,"records":current.records,"report":current_report},
            "next_original": {"manifest":next_original.manifest,"records":next_original.records},
            "old_lookup": {"manifest":old_lookup.manifest,"records":old_lookup.records,"report":old_report},
            "next_current": {"manifest":next_current.manifest,"records":next_current.records},
            "source_reader_queries":source_reader_queries,
            "source_total_allowance_including_session_setup":source_total_allowance,
            "fixture_dispatch_cap_including_setup_identity_warm_commands_gates_cleanup":FIXTURE_DISPATCH_CAP,
            "combined_dispatch_cap":source_total_allowance+FIXTURE_DISPATCH_CAP,
            "fixture_rows_per_count":100,"fixture_table_seed_rows":102,"fixture_database_data_limit_mb":64,
            "workload_rows_written":0,"actor_lock_timeout_ms":15000,"case_timeout_ms":35000,
            "same_label_is_native_identity":false,"session_number_reused":session_number_reused,
            "old_request_ended_inferred_from_missing_row":false,"earlier_executor_plan_attested":false,
            "cache_totals_are_current_request_work":false,"azure_native_factory_verified":false,
            "native_cost_qualified":false,"originals_reverified_after_actors_retired":true,
        }),
    )?;
    Ok(())
}

fn selected(focus: &ActivityRequestFocus) -> CollectionSelection {
    CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, focus.clone())
}
async fn capture(
    captures: &mut OwnedCaptures,
    selection: CollectionSelection,
    cancellation: &CollectionCancellation,
) -> Result<Box<Captured>> {
    let captured = Box::new(Box::pin(captures.capture(selection, cancellation)).await?);
    require_readable_capture(&captured)?;
    Ok(captured)
}
fn request_focus(captured: &Captured, session: &NativeActivityIdentity) -> Result<ActivityRequestFocus> {
    let source = captured.source()?;
    let native = source
        .observation
        .activity()
        .ok_or_else(|| culprit_model::error::Error::invalid("native Activity source absent"))?;
    let context = captured.activity_context()?;
    let matches = captured
        .records
        .iter()
        .enumerate()
        .filter_map(|(ordinal, row)| match &row.record {
            TelemetryRecord::Activity(row)
                if row.key.session == *session && row.scope == ActivityScopeBasis::RequestDatabase =>
            {
                Some((ordinal, row.as_ref()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [(ordinal, row)] = matches.as_slice() else {
        return Err(culprit_model::error::Error::invalid("one genuine owned current request required"));
    };
    let focus = ActivityRequestFocus {
        partition: context.partition,
        target: context.target,
        source: source.source.clone(),
        database_writable: context.database_writable,
        parent: captured.reference(*ordinal)?,
        epoch: native
            .epoch
            .clone()
            .ok_or_else(|| culprit_model::error::Error::invalid("native Activity epoch absent"))?,
        original_observed_at: native.at.clone(),
        statement_identity: row
            .statement_identity
            .clone()
            .ok_or_else(|| culprit_model::error::Error::invalid("native statement token absent"))?,
        original: (**row).clone(),
    };
    if !CurrentRequestWorkProfile::MssqlRequest.accepts_focus(&focus) {
        return Err(culprit_model::error::Error::invalid("native focus is not a supported request identity"));
    }
    Ok(focus)
}
fn require_native_positive(captured: &Captured, focus: &ActivityRequestFocus) -> Result<()> {
    let source = captured.source()?;
    let Some((profile, snapshot, result)) = source.observation.current_request_work_result() else {
        return Err(culprit_model::error::Error::invalid("current-work header absent"));
    };
    if profile != CurrentRequestWorkProfile::MssqlRequest
        || snapshot.records != 1
        || captured.records.len() != 1
        || result.focus.as_deref() != Some(focus)
        || result.binding != FocusedRequestBinding::Matched
        || result.membership != FocusedRequestMembership::Observed
    {
        return Err(culprit_model::error::Error::invalid(
            "current-work source did not retain its exact original native focus",
        ));
    }
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::CurrentRequestWork(row),
            )),
        ..
    }) = &captured.records[0].record
    else {
        return Err(culprit_model::error::Error::invalid("current-work row absent"));
    };
    let work = &row.work;
    if row.actor != focus.original.key
        || work.elapsed_ms.is_none()
        || work.cpu_ms.is_none()
        || [&work.reads, &work.writes, &work.logical_reads, &work.rows_returned]
            .into_iter()
            .any(|count| count.is_none())
        || !matches!(&work.current_plan, MssqlCurrentRequestPlan::Observed { .. })
        || captured.manifest.source_queries != 10
    {
        return Err(culprit_model::error::Error::invalid("native request/cache fields were not genuinely observed"));
    }
    Ok(())
}
fn require_no_predecessor_work(captured: &Captured, focus: &ActivityRequestFocus) -> Result<()> {
    let source = captured.source()?;
    let Some((_, snapshot, result)) = source.observation.current_request_work_result() else {
        return Err(culprit_model::error::Error::invalid("current-work header absent"));
    };
    if result.focus.as_deref() != Some(focus)
        || result.membership != FocusedRequestMembership::NotObserved
        || snapshot.records != 0
        || !captured.records.is_empty()
        || captured.manifest.source_queries != 7
        || snapshot.sources.iter().any(|source| source.state != SourceState::Partial || source.complete_scope)
    {
        return Err(culprit_model::error::Error::invalid(
            "old native request gained replacement work or a complete absence claim",
        ));
    }
    Ok(())
}
fn report(captured: &Captured) -> Result<CurrentRequestWorkReport> {
    let source = captured.source()?;
    let Some((profile, snapshot, result)) = source.observation.current_request_work_result() else {
        return Err(culprit_model::error::Error::invalid("current-work header absent"));
    };
    let observations = captured
        .records
        .iter()
        .map(|row| match &row.record {
            TelemetryRecord::Operational(
                obs @ culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::CurrentRequestWork(_),
                        )),
                    ..
                },
            ) => Ok(obs.clone()),
            _ => Err(culprit_model::error::Error::invalid("foreign current-work row")),
        })
        .collect::<Result<Vec<_>>>()?;
    culprit_core::analysis::current_request_work::explain(
        &CurrentRequestWorkSnapshot {
            profile,
            source: source.source.clone(),
            context: result.read_context(source, snapshot),
            coverage: snapshot.sources[0].clone(),
            result: result.clone(),
            observations,
        },
        true,
    )
}

#[test]
fn native_case_and_capture_measure_concrete_future_storage_and_heap_owned_output_without_polling() {
    fn future_bytes<Arguments, Function, Future>(_: Function) -> usize
    where
        Function: FnOnce(Arguments) -> Future,
    {
        std::mem::size_of::<Future>()
    }
    // This measures the actual prove/capture state, not a Pin<Box<dyn Future>> pointer. It complements the
    // default-stack owned native execution: state size alone cannot bound synchronous poll temporaries.
    const MAX_CASE_FUTURE_BYTES: usize = 32 * 1024;
    const MAX_CAPTURE_FUTURE_BYTES: usize = 4 * 1024;
    const MAX_CAPTURE_OUTPUT_BYTES: usize = 128;
    let case = future_bytes(
        |(fixture, cancellation): (&'static mut PageFixture<'static>, &'static CollectionCancellation)| {
            prove(fixture, cancellation)
        },
    );
    let selected = future_bytes(
        |(captures, selection, cancellation): (
            &'static mut OwnedCaptures,
            CollectionSelection,
            &'static CollectionCancellation,
        )| capture(captures, selection, cancellation),
    );
    let output = std::mem::size_of::<Result<Box<Captured>>>();
    assert!(case <= MAX_CASE_FUTURE_BYTES, "concrete native case future: {case} bytes");
    assert!(selected <= MAX_CAPTURE_FUTURE_BYTES, "concrete owned capture future: {selected} bytes");
    assert!(output <= MAX_CAPTURE_OUTPUT_BYTES, "heap-owned native capture result: {output} bytes");
}
