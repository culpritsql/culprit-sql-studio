//! An owned metadata experiment, not a runtime-population fallback or a source-cost qualification.
use super::*;
use crate::read::measurement::shutdown_state;
use crate::test_support::OwnedSourceFixture;
use crate::test_support::owned_case::finish_case;
use crate::test_support::owned_case::until_cancelled;
use crate::test_support::query_store_probes;
use crate::test_support::query_store_probes::ProbePolicy;
use crate::test_support::receipt_directory;
use crate::test_support::save_cost_receipt;
use futures_util::FutureExt;
use serde_json::json;
use std::{panic::AssertUnwindSafe, path::Path, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod tests;
use culprit_mssql_knowledge::query_store::reads::reader::fixture::{RUNTIME_SAMPLE_ROWS, observe};

const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const EXPERIMENT_TIMEOUT: Duration = Duration::from_secs(60);
const SOURCE_DISPATCHES: u32 = 7;

#[tokio::test]
#[ignore = "requires fresh explicit nonce-owned loopback SQL Server READ_WRITE/ALL Query Store and CULPRIT_NATIVE_COST_RECEIPT_DIR; select query_store::reader::native_population_profile explicitly; never enable trace flags"]
async fn owned_replica_capture_metadata_preserves_before_after_native_flags_and_raw_group_values() {
    let directory = receipt_directory();
    let cancellation = CancellationToken::new();
    let (admission_expired, fixture) = finish_case(
        Instant::now() + ADMISSION_TIMEOUT,
        &cancellation,
        OwnedSourceFixture::open("culprit-population-profile"),
    )
    .await;
    let fixture = fixture.expect("exact nonce-owned loopback database");
    assert!(!admission_expired, "fixture admission settled after its deadline");
    let started = Instant::now();
    let (expired, outcome) = finish_case(
        started + EXPERIMENT_TIMEOUT,
        &cancellation,
        AssertUnwindSafe(run(&fixture, &directory, &cancellation)).catch_unwind(),
    )
    .await;
    save_cost_receipt(&directory, "population-profile-outcome", &json!({
        "case_deadline_exceeded":expired,"cancellation_requested":cancellation.is_cancelled(),
        "completed":!expired && matches!(&outcome,Ok(Ok(()))),
        "source_shutdown":shutdown_state(fixture.pool.source_shutdown()),
        "fixture_admission_client_elapsed_ms":fixture.admission_elapsed_ms,
        "full_experiment_client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
        "production_admission":"unqualified","native_cpu_io_cost_qualified":false,
        "cleanup":"original read owners settle or fence before this outcome; supervisor owns final nonce database and probe table teardown; no workers or instrumentation changes",
    })).expect("private population-profile outcome receipt");
    match outcome {
        Ok(result) => result.expect("bounded native metadata experiment"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert!(!expired, "original owners settled after the absolute experiment deadline");
}

async fn run(fixture: &OwnedSourceFixture, directory: &Path, cancellation: &CancellationToken) -> Result<()> {
    let originals = query_store_probes::seed(
        fixture,
        directory,
        cancellation,
        64,
        ProbePolicy::Collector,
        "population-profile-setup",
    )
    .await?;
    let original = originals.values().next().ok_or_else(invalid_data)?;
    let started = Instant::now();
    // Preparation and observer work remain visible in the original measurement report. This budget covers
    // exactly seven single-result-set dispatches, each containing one explicitly accounted statement.
    let budget = CollectionBudget {
        max_queries: SOURCE_DISPATCHES,
        statement_timeout_ms: 1500,
        total_timeout_ms: 10_000,
        ..Default::default()
    };
    let mut owner = match crate::test_support::measured_read(
        fixture.pool.clone(),
        fixture.port,
        fixture.password().expose_secret(),
        &fixture.database,
        budget,
    )
    .await
    {
        Ok(owner) => owner,
        Err(error) => {
            save_cost_receipt(
                directory,
                "population-profile-open-failure",
                &json!({
                    "error":error.code,"error_detail":error.detail,"scope":null,"accounting":null,
                    "pool_source_shutdown":shutdown_state(fixture.pool.source_shutdown()),
                    "limitation":"opening failed before a measured owner was returned; original scope and accounting are unavailable",
                }),
            )?;
            return Err(error);
        }
    };
    let mut observations = culprit_mssql_knowledge::query_store::reads::reader::fixture::Observations::default();
    let outcome = AssertUnwindSafe(until_cancelled(
        cancellation,
        observe(&mut owner, original, &fixture.database, &mut observations),
    ))
    .catch_unwind()
    .await;
    let before_close = owner.report();
    let shutdown = owner.close().await;
    let written = save_cost_receipt(
        directory,
        "population-profile-native",
        &json!({
            "scope":owner.scope(),"query_identity":original,"source_dispatches":owner.queries(),
            "planned_source_statements":SOURCE_DISPATCHES,"runtime_sample_row_limit":RUNTIME_SAMPLE_ROWS,
            "observations":observations,"configuration_unchanged":observations.configuration_unchanged(),
            "runtime_sample_is_complete_population":false,
            "error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "error_detail":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).and_then(|error|error.detail),
            "panicked":outcome.is_err(),"shutdown":shutdown_state(shutdown),
            "accounting_before_close":before_close,"accounting_after_close":owner.report(),
            "full_profile_including_preparation_and_observer_client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
            "production_admission":"unqualified","native_cpu_io_cost_qualified":false,
            "limitation":"read-only observed configuration and a bounded historical fragment sample; missing or changing configuration remains unknown; a numeric replica group is not a physical member or a documented primary/disabled sentinel; no settings, flags, instrumentation or workload retries",
        }),
    );
    let result = match outcome {
        Ok(result) => result,
        Err(panic) => {
            if let Err(error) = written {
                receipt_failure(&error);
            }
            std::panic::resume_unwind(panic)
        }
    };
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    match result {
        Err(original) => {
            if let Err(error) = written {
                receipt_failure(&error);
            }
            Err(original)
        }
        Ok(()) => {
            written?;
            assert_eq!(owner.queries(), SOURCE_DISPATCHES, "no follow-up discovery or retry");
            assert!(!owner.source_metrics().ok_or_else(invalid_data)?.has_unconfirmed_work());
            Ok(())
        }
    }
}

fn receipt_failure(error: &culprit_model::Error) {
    eprintln!("population-profile receipt unavailable: code={:?},detail={:?}", error.code, error.detail);
}
