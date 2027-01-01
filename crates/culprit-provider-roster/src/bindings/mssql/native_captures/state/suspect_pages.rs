//! Seal and reopen an actual native suspect-page history point after exact controlled seeding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::dataset::MssqlDataset;

use super::OwnedCaptures;
use crate::mssql::native_captures::Captured;
use crate::mssql::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{coverage::SourceState, error::Result};
use culprit_mssql::{row::invalid_data, suspect_pages};
use culprit_mssql_provider::native_test_support::{
    OwnedSourceFixture, SUSPECT_HISTORY_CONTROL_QUERIES, SuspectHistoryControl, finish_case, receipt_directory,
    save_cost_receipt, shutdown_state,
};
use culprit_protocol::SourceShutdown;
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{future::Future, mem::size_of, panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

fn validate(
    captured: &Captured,
    fixture: &OwnedSourceFixture,
    (native_database_id, active_max): (u32, &str),
) -> Result<()> {
    let source = captured.source()?;
    let context = suspect_pages::recorded_context(source)?;
    if context.target.database().is_none_or(|database| database.database != fixture.database())
        || context.database_writable != Some(true)
        || captured.manifest.source_queries != 11
        || captured.records.len() != 1
        || source.observation.snapshot().is_none_or(|header| header.sources[0].state != SourceState::Collected)
    {
        return Err(invalid_data());
    }
    let record = &captured.records[0].record;
    captured.reference(0)?.validate_canonical_record(source, record)?;
    let row = record.operational().ok_or_else(invalid_data)?;
    let read = suspect_pages::read_rows(source, &[row], true)?;
    let [point] = read.rows.as_slice() else { return Err(invalid_data()) };
    if point.row.native_database_id != native_database_id
        || point.row.active_rows.get() != 3
        || point.row.retained_rows.get() != 6
        || point.row.last_reported_time_without_offset.as_deref() != Some(active_max)
        // The fixture dates its damaged pages to the year 2000, and has only just created the database.
        || point.row.before_database.as_ref().map(|before| before.pages.get()) != Some(3)
        || point.row.pages.iter().any(|page| page.minutes_ago.is_none_or(|minutes| minutes < 13_000_000))
        || !point.observed_at.as_str().ends_with('Z')
        || point.observed_at.as_str() == active_max
    {
        return Err(invalid_data());
    }
    Ok(())
}

fn capture<'a>(
    originals: &'a mut OwnedCaptures,
    cancellation: &'a CancellationToken,
) -> LocalBoxFuture<'a, Result<Box<Captured>>> {
    Box::pin(async move {
        Box::pin(originals.capture(
            CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::SuspectPages,
            ))),
            cancellation,
        ))
        .await
        .map(Box::new)
    })
}

fn work<'a>(
    control: &'a mut SuspectHistoryControl<'_>,
    cancellation: &'a CancellationToken,
    fixture: &'a OwnedSourceFixture,
    originals: &'a mut OwnedCaptures,
) -> LocalBoxFuture<'a, Result<Box<Captured>>> {
    Box::pin(async move {
        Box::pin(control.prepare(cancellation)).await?;
        let captured = capture(originals, cancellation).await?;
        validate(&captured, fixture, control.expected_active_point()?)?;
        Box::pin(originals.verify_retained(&captured)).await?;
        Ok(captured)
    })
}

fn run<'a>(
    fixture: &'a OwnedSourceFixture,
    cancellation: &'a CancellationToken,
    originals: &'a mut OwnedCaptures,
) -> LocalBoxFuture<'a, Result<()>> {
    Box::pin(async move {
        let mut control = fixture.suspect_history_control()?;
        let work = AssertUnwindSafe(work(&mut control, cancellation, fixture, originals)).catch_unwind().await;
        // Settle the control session even if archive assertions fail.
        let settlement = Box::pin(control.finish(cancellation)).await;
        let metrics = settlement.metrics.map(culprit_core::telemetry::ReadWorkMetrics::from);
        let saved = save_cost_receipt(
            &receipt_directory(),
            "suspect-page-manufactured-history-control",
            &serde_json::json!({
                "manufactured_history_rows":true,"actual_corruption_proven":false,"native_cost_approved":false,
                "seed_completed":settlement.seeded,"cleanup_confirmed":settlement.seeded&&settlement.cleanup.is_ok(),
                "cleanup_error_code":settlement.cleanup.as_ref().err().map(|error|error.code),
                "shutdown":shutdown_state(settlement.shutdown),
                "control_queries":settlement.queries,"control_metrics":metrics,
                "supervisor_destruction_required":!settlement.seeded||settlement.cleanup.is_err()||settlement.shutdown!=SourceShutdown::Quiescent,
            }),
        );
        let captured = match work {
            Ok(result) => result?,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        settlement.cleanup?;
        if settlement.shutdown != SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        if settlement.queries != SUSPECT_HISTORY_CONTROL_QUERIES
            || metrics.as_ref().is_none_or(|metrics| metrics.has_unconfirmed_work())
            || fixture.source_shutdown() != SourceShutdown::Quiescent
        {
            return Err(invalid_data());
        }
        saved?;
        save_cost_receipt(
            &receipt_directory(),
            "suspect-page-history-original",
            &serde_json::json!({
                "manifest":captured.manifest,"original_records":captured.records,"capture_export_ms":captured.capture_export_ms,
                "manufactured_history_rows":true,"selected_rows":6,"active_rows":3,"foreign_rows":1,
                "actual_corruption_proven":false,"native_cost_approved":false,"historical_database_incarnation_proven":false,
            }),
        )?;
        Ok(())
    })
}

fn assert_future<A, F: Future>(phase: &str, _create: impl FnOnce(A) -> F) {
    let frame = size_of::<F>();
    let output = size_of::<F::Output>();
    eprintln!("suspect manufactured {phase}: future={frame},output={output}");
    assert!(frame <= 4096 && output <= 4096, "{phase} must fit the installed fixture's poll stack");
}

#[test]
fn actual_manufactured_history_archive_future_types_fit_the_poll_stack() {
    assert_future(
        "fixture",
        |(fixture, cancellation, originals): (
            &'static OwnedSourceFixture,
            &'static CancellationToken,
            &'static mut OwnedCaptures,
        )| run(fixture, cancellation, originals),
    );
    assert_future(
        "archive work",
        |(control, cancellation, fixture, originals): (
            &'static mut SuspectHistoryControl<'static>,
            &'static CancellationToken,
            &'static OwnedSourceFixture,
            &'static mut OwnedCaptures,
        )| work(control, cancellation, fixture, originals),
    );
    assert_future(
        "archive capture",
        |(originals, cancellation): (&'static mut OwnedCaptures, &'static CancellationToken)| {
            capture(originals, cancellation)
        },
    );
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned SQL Server16+ fixture; history source cost remains unqualified"]
async fn owned_suspect_page_history_uses_the_existing_reader_and_sealed_original_without_integrity_work() {
    let cancellation = CancellationToken::new();
    let (expired, fixture) = finish_case(
        tokio::time::Instant::now() + Duration::from_secs(10),
        &cancellation,
        OwnedSourceFixture::open("culprit-suspect-pages"),
    )
    .await;
    let fixture = fixture.expect("positively nonce-owned original fixture");
    assert!(!expired);
    let mut originals = OwnedCaptures::new(fixture.provider()).unwrap();
    let (expired, outcome) = finish_case(
        tokio::time::Instant::now() + Duration::from_secs(20),
        &cancellation,
        run(&fixture, &cancellation, &mut originals),
    )
    .await;
    outcome.expect(
        "manufactured native history counts, excluded foreign/repair times, original proof and confirmed cleanup",
    );
    assert!(!expired);
}
