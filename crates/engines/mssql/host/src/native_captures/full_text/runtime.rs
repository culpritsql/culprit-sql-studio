//! One native runtime-positive original; no retry, synthetic status or inference from a control command.

use super::*;
use culprit_core::{EngineReport, EngineReportKind, retained_synthesis::operational_reports::explain_rows};
use culprit_model::coverage::SourceState;
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_mssql::operations::full_text_populations::FullTextPopulationReport;
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql_provider::native_test_support::{OwnedSourceFixture, receipt_directory, save_cost_receipt};

struct Original {
    owner: OwnedCaptures,
    capture: Captured,
    report: serde_json::Value,
}

pub(super) async fn run() {
    let directory = receipt_directory().join("full-text-runtime-positive");
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(&directory).expect("fresh private receipt child for one owned FTS runtime case");
    let started = std::time::Instant::now();
    let owned = OwnedSourceFixture::open("culprit-full-text-runtime-fixture").await.unwrap();
    let mut fixture = Fixture::new(&owned);
    let body = AssertUnwindSafe(async {
        fixture.initialize(true).await?;
        fixture.start_full_population().await?;
        let (mut owner, original) = *capture(&mut fixture).boxed_local().await?;
        // Preserve the sealed original before any positive-state assertion, stop control or later failure.
        save_cost_receipt(
            &directory,
            "runtime-original-before-stop",
            &serde_json::json!({
                "manifest":original.manifest,"original_records":original.records,
                "requested_start_is_not_an_observed_status":true,"native_cost_approved":false,
            }),
        )?;
        let report = serde_json::to_value(report(&original)?).unwrap();
        fixture.stop_original_population().await;
        owner.verify_retained(&original).boxed_local().await?;
        assert_eq!(serde_json::to_value(report_from_capture(&original)?).unwrap(), report);
        Ok::<_, culprit_model::error::Error>(Box::new(Original { owner, capture: original, report }))
    })
    .catch_unwind()
    .await;
    // Always settle/retire the original command/capture owners before propagation. No replacement SQL
    // follows uncertainty; started/stopped native background work stays with the nonce supervisor.
    let cleanup = AssertUnwindSafe(fixture.cleanup()).catch_unwind().await;
    let saved = save_cost_receipt(
        &directory,
        "runtime-case",
        &serde_json::json!({
            "body_error":body.as_ref().ok().and_then(|result|result.as_ref().err()),
            "panicked":body.is_err(),"cleanup_error":cleanup.as_ref().ok().and_then(|result|result.as_ref().err()),
            "cleanup_panicked":cleanup.is_err(),"fixture":fixture.runtime_accounting(),
            "canonical_capture_cap":1,"canonical_source_query_cap_including_setup":12,
            "native_queries_after_original_stop_or_cleanup_for_replay":0,
            "elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
            "background_idle_proved":false,"native_cost_approved":false,
        }),
    );
    let mut original = match body {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => result.expect("one genuine selected native full-population runtime row is required"),
    };
    cleanup.expect("original cleanup owner returned").expect("unsafe fixture SQL remained withheld");
    saved.expect("write the private case receipt after original outcome and settlement");
    original.owner.verify_retained(&original.capture).boxed_local().await.unwrap();
    assert_eq!(serde_json::to_value(report_from_capture(&original.capture).unwrap()).unwrap(), original.report);
    assert_eq!(original.capture.manifest.source_queries, 10);
    save_cost_receipt(
        &directory,
        "runtime-original-retained",
        &serde_json::json!({
            "successful_runtime_positive":true,"original_manifest":original.capture.manifest,
            "original_records":original.capture.records,"original_report":original.report,
            "original_replay_after_stop_command_and_withheld_ddl_unchanged":true,
            "background_idle_proved":false,"background_cleanup_owner":"nonce-owned disposable supervisor",
            "native_runtime_status_observed_not_inferred_from_start":true,
            "aborted_population_established":false,"native_cost_approved":false,
        }),
    )
    .unwrap();
}

fn report_from_capture(captured: &Captured) -> Result<FullTextPopulationReport> {
    explain(captured.source()?, captured.records.iter().map(|record| &record.record))
}
fn explain<'a>(
    source: &CollectionDescription,
    records: impl Iterator<Item = &'a TelemetryRecord>,
) -> Result<FullTextPopulationReport> {
    let rows = records.map(|record| {
        let TelemetryRecord::Operational(row) = record else { return Err(invalid_data()) };
        Ok(row)
    });
    let kind = EngineReportKind::Mssql(MssqlReportKind::FullTextPopulations);
    match explain_rows(kind, source, rows.collect::<Result<Vec<_>>>()?, true)? {
        EngineReport::Mssql(MssqlReport::FullTextPopulations(mut reports)) => reports.pop().ok_or_else(invalid_data),
        _ => Err(invalid_data()),
    }
}
fn report(captured: &Captured) -> Result<FullTextPopulationReport> {
    let report = report_from_capture(captured)?;
    let observations = captured.records.iter().map(|record| &record.record).collect::<Vec<_>>();
    require_positive(&report, &observations)?;
    Ok(report)
}
fn require_positive(report: &FullTextPopulationReport, records: &[&TelemetryRecord]) -> Result<()> {
    if report.source.state != SourceState::Collected || report.observed_rows == 0 || !report.read_complete {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    for record in records {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlFullTextPopulation(point),
                )),
            ..
        }) = record
        else {
            return Err(invalid_data());
        };
        if point.population_type != Some(1) || !matches!(point.status, Some(3 | 5 | 7)) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::telemetry::fixture::{cases::FullTextPopulationCase, recorded::full_text_population_evidence};

    #[test]
    fn runtime_positive_needs_actual_full_population_rows_and_qualified_native_status() {
        for case in FullTextPopulationCase::ALL {
            let (source, records) = full_text_population_evidence(case);
            let report = explain(&source, records.iter()).unwrap();
            let native = records.iter().collect::<Vec<_>>();
            let expected = matches!(case, FullTextPopulationCase::Processing | FullTextPopulationCase::Stopped);
            assert_eq!(require_positive(&report, &native).is_ok(), expected, "{case:?}");
        }
    }
}
