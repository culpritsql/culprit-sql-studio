//! Exercise the installed shared history reader while its original, nonce-owned XE emitter changes.

use super::MssqlBinding;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::{CaptureIdentity, time::SourceContinuity};
use culprit_mssql_provider::{
    capture_budgets::bounded,
    native_test_support::{
        EventFile, SystemHealthFixture, receipt_directory, run_system_health_fixture, save_cost_receipt,
    },
};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourceShutdown, TelemetryStream};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use culprit_read::invalid_source;
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;

#[derive(Clone, Copy)]
enum Case {
    Absolute,
    /// As on a server that nobody configured.
    Name,
    InFolder,
}
impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::Absolute => "configured-system-health-absolute",
            Self::Name => "configured-system-health-name",
            Self::InFolder => "configured-system-health-relative",
        }
    }
}

struct Capture {
    observed: Result<(CollectionDescription, Vec<TelemetryRecord>, SourceCompletion)>,
    shutdown: SourceShutdown,
    metrics: Option<ReadWorkMetrics>,
    queries: u32,
    constructor_queries: u32,
    emitter_control: Option<&'static str>,
    /// How many deadlocks the next poll found, in files to which nothing was added.
    found_again: Option<usize>,
}

async fn read(source: &mut TelemetrySource) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let description = source.describe().await?;
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, cursor.as_deref()).await?
        else {
            return Err(invalid_source());
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            return Ok((description, records));
        }
    }
}

async fn capture(fixture: &SystemHealthFixture, case: Case) -> Result<Capture> {
    let (provider, instance, until) = fixture.shared_history_origin().await?;
    let end = culprit_model::parse_utc_instant(&until).map_err(|_| invalid_source())?;
    let mut requested = CollectionRequest {
        subject: CollectionSubject::Shared { resource: instance },
        selection: CollectionSelection::DeadlockHistory {
            from: (end - chrono::Duration::minutes(1)).to_rfc3339(),
            until,
            after: None,
        },
        budget: bounded("mssql.system-health-deadlocks", &CollectionBudget::default()),
    };
    let provider = MssqlBinding(provider);
    let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&requested))?;
    let constructor_queries = source.query_count();
    let mut emitter_control = None;
    let observed = AssertUnwindSafe(async {
        let (description, records) = read(source.as_mut()).await?;
        if !matches!(case, Case::InFolder) {
            fixture.cycle_and_stop_emitter().await?;
            emitter_control = Some("stop-start-stop-acknowledged");
        }
        let completion = source.finish().await?;
        Ok((description, records, completion))
    })
    .catch_unwind()
    .await;
    // The same original reader settles before any result/metric assertion, receipt, restoration or later case.
    let shutdown = source.close().await;
    let observed = match observed {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let mut found_again = None;
    if let (Ok((description, ..)), CollectionSelection::DeadlockHistory { after, .. }) =
        (&observed, &mut requested.selection)
    {
        *after = description.observation.events().and_then(|events| events.next.clone());
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&requested))?;
        let next = read(source.as_mut()).await;
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        found_again = Some(next?.1.len());
    }
    Ok(Capture {
        found_again,
        observed,
        shutdown,
        metrics: source.read_metrics(),
        queries: source.query_count(),
        constructor_queries,
        emitter_control,
    })
}

async fn run(case: Case) {
    let roster = culprit_portable_roster::builtin_roster();
    let file = match case {
        Case::Absolute => EventFile::Absolute,
        Case::Name => EventFile::Name,
        Case::InFolder => EventFile::InFolder,
    };
    let captured = run_system_health_fixture(case.name(), file, move |fixture| {
        Box::pin(async move { capture(fixture, case).await })
    })
    .await
    .expect("owned source lifecycle and exact original XE restoration");
    let receipt = serde_json::json!({
        "case":case.name(),"source_queries":captured.queries,"factory_constructor_queries":captured.constructor_queries,"emitter_control":captured.emitter_control,
        "shutdown":match captured.shutdown {SourceShutdown::Quiescent=>"quiescent",SourceShutdown::Unconfirmed=>"unconfirmed"},
        "source_read_metrics":captured.metrics.as_ref(),
        "description":captured.observed.as_ref().ok().map(|observed|&observed.0),
        "records":captured.observed.as_ref().ok().map(|observed|&observed.1),
        "error":captured.observed.as_ref().err().map(|error|error.code),
        "fixture_native_owner_preparation_queries":2,"administrative_fixture_setup_in_source_metrics":false,
        "production_admission":"unqualified","native_cpu_io_cost_qualified":false,"found_again":captured.found_again,
    });
    save_cost_receipt(&receipt_directory(), case.name(), &receipt)
        .expect("retain source outcome privately after settlement and restoration");
    assert_eq!(captured.shutdown, SourceShutdown::Quiescent);
    assert_eq!(captured.constructor_queries, 0, "the actual provider factory stays lazy");
    let metrics = captured.metrics.expect("original source work metrics");
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.untracked_tasks, 0);
    match case {
        Case::Absolute | Case::Name => {
            // The reader checks pressure before opening the event files. Connection setup has its own slot.
            assert_eq!(captured.queries, 8);
            assert_eq!(captured.found_again, Some(0), "the next poll goes on behind the deadlock");
            assert_eq!(
                bounded("mssql.system-health-deadlocks", &CollectionBudget::default()).max_queries,
                captured.queries + 1
            );
            assert_eq!(captured.emitter_control, Some("stop-start-stop-acknowledged"));
            let (description, records, completion) = captured.observed.expect("the configured file");
            assert_eq!(completion, SourceCompletion::Verified);
            assert!(matches!(description.target, CollectionTarget::Shared(_)));
            assert_eq!(description.continuity, SourceContinuity::Unverified);
            assert!(!description.observation.events().unwrap().history_complete);
            assert!(!records.is_empty(), "the owned deadlock must be retained in the configured file");
            let identity = CaptureIdentity { observation_id: case.name().into(), revision: None };
            for record in records {
                let exported = ExportedRecord::new_in(
                    &description,
                    &identity,
                    record,
                    roster.require(&description.target.engine()).unwrap(),
                )
                .unwrap();
                let TelemetryRecord::Deadlock(row) = exported.record else { panic!("native deadlock event") };
                assert!(row.is_valid());
                assert!(row.processes.iter().all(|process| process.login.is_some() && process.host.is_some()));
            }
        }
        Case::InFolder => {
            assert_eq!(captured.queries, 3, "native owner plus configured metadata only; no file/target-data fallback");
            assert_eq!(captured.observed.unwrap_err().code, culprit_model::ErrorCode::Unsupported);
        }
    }
}

#[tokio::test]
#[ignore = "requires nonce-owned disposable SQL Server and private native receipts; changes/restores only owned XE target"]
async fn an_owned_absolute_configured_target_preserves_native_deadlock_history_and_original_source_settlement() {
    run(Case::Absolute).await;
}

#[tokio::test]
#[ignore = "requires nonce-owned disposable SQL Server and private native receipts; changes/restores only owned XE target"]
async fn an_owned_target_with_only_a_file_name_gives_its_deadlock_history() {
    run(Case::Name).await;
}

#[tokio::test]
#[ignore = "requires nonce-owned disposable SQL Server and private native receipts; changes/restores only owned XE target"]
async fn an_owned_relative_configured_target_is_unavailable_without_a_file_or_runtime_target_fallback() {
    run(Case::InFolder).await;
}
