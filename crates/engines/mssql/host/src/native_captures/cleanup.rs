//! Preserve the native cleanup participants and their canonical before, active and recovered originals.

use culprit_model::Counter;
use culprit_mssql::{operations::transactions::MssqlCleanupHorizon, resources::session_read::NativeReadSettlement};

use super::{Captured, OwnedCaptures};
use culprit_core::telemetry::*;
use culprit_model::{NativeActivityIdentity, error_detail::CollectionStop, time::ObservationBounds};
use culprit_model::{cleanup_report::CleanupReport, coverage::SourceOutcome, error::Result};
use culprit_mssql::row::invalid_data;
use culprit_mssql_provider::native_test_support::{CleanupFixture, finish_case, receipt_directory, save_cost_receipt};
use culprit_protocol::CollectionStatus;
use futures_util::FutureExt;
use serde_json::json;
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod counterexamples;

const CASE_TIMEOUT: Duration = Duration::from_secs(45);

struct Fixture {
    native: CleanupFixture,
    retained_source_queries: u32,
    original_evidence: Vec<serde_json::Value>,
}

impl Fixture {
    fn retain_stage(&mut self, stage: &str, captured: &Captured) {
        self.retained_source_queries += captured.manifest.source_queries;
        self.original_evidence.push(json!({
            "stage": stage,
            "manifest": &captured.manifest,
            "records": &captured.records,
        }));
    }
}

fn check_cancellation(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
}

async fn exercise(fixture: &mut Fixture, cancellation: &CancellationToken) -> Result<serde_json::Value> {
    check_cancellation(cancellation)?;
    fixture.native.setup().await?;
    check_cancellation(cancellation)?;
    fixture.native.begin_generation().await?;
    check_cancellation(cancellation)?;
    fixture.native.begin_protection().await?;
    check_cancellation(cancellation)?;
    let generator = fixture.native.generator().await?;
    let protector = fixture.native.protector().await?;
    assert_ne!(generator.session, protector.session);
    assert_ne!(generator.transaction, protector.transaction);
    check_cancellation(cancellation)?;
    let updated_rows = fixture.native.update_protected_rows().await?;
    let mut captures = OwnedCaptures::new(fixture.native.provider())?;
    let original = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("both-alive", &original);
    let original_horizon = horizon(&original);
    let original_generator = original_horizon.oldest_confirmed.as_ref().expect("live logged generator");
    assert!(generator.matches(original_generator));
    assert!(original_generator.log_record_count.is_some_and(|count| count.get() > 0));
    assert_eq!(original_generator.snapshot_isolation, Some(false));
    assert!(original_generator.row_version_participant);
    fixture.native.finish_generation().await?;
    // This is the same previously established snapshot, not a replacement transaction or a new input.
    fixture.native.require_protected_snapshot().await?;
    let protected = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("original-protector", &protected);
    let protected_horizon = horizon(&protected);
    let original_protector = protected_horizon.oldest_confirmed.as_ref().expect("original protecting snapshot");
    assert!(protector.matches(original_protector));
    assert_eq!(original_protector.snapshot_isolation, Some(true));
    assert_eq!(original_protector.log_record_count, Some(Counter::new(0)));
    assert!(original_protector.row_version_participant);
    assert!(
        version_kibibytes(&protected) > 0,
        "the native database gauge must observe retained versions; no byte attribution is inferred"
    );
    fixture.native.finish_protection().await?;
    let recovered = capture(&mut captures, cancellation).await?;
    fixture.retain_stage("protection-ended", &recovered);
    assert!(horizon(&recovered).oldest_confirmed.is_none());
    assert!(horizon(&recovered).oldest_unattributed_versioning.is_none());
    for (before, after) in [(&original, &protected), (&protected, &recovered)] {
        assert_same_source(before, after)?;
    }
    for captured in [&original, &protected, &recovered] {
        captures.verify_retained(captured).await?;
    }
    let reports = [report(&original)?, report(&protected)?, report(&recovered)?];
    assert!(
        reports[0].entries[0]
            .explanation
            .contains(&culprit_model::t!("view.cleanup.transaction.context.logged_versioning"))
    );
    assert!(
        reports[1].entries[0]
            .explanation
            .contains(&culprit_model::t!("view.cleanup.transaction.context.snapshot_zero_log"))
    );
    assert!(reports[2].entries.iter().all(|entry| entry.mechanisms.is_empty()));
    Ok(json!({
        "reports":reports,
        "updated_rows":updated_rows+1,
        "source_dispatches":33,
        "source_session_setup_dispatches":1,
        "source_session_reused":true,
        "native_session_work_is_partial_self_observation":true,
        "login_and_logon_trigger_cost_measured":false,
        "version_bytes_attributed_to_participant":false,
        "immediate_byte_reclamation_required":false,
        "cost_qualified":false,
    }))
}
async fn capture(captures: &mut OwnedCaptures, cancel: &CancellationToken) -> Result<Captured> {
    let captured = captures.capture(CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup), cancel).await?;
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    assert_eq!(captured.manifest.source_queries, 11);
    let native = captured.source()?.observation.snapshot().ok_or_else(invalid_data)?;
    assert!(native.sources.iter().all(|source| matches!(
        source.state,
        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::NotApplicable
    )));
    assert!(
        native
            .sources
            .iter()
            .any(|source| source.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id
                && source.state == culprit_model::coverage::SourceState::NotApplicable)
    );
    Ok(captured)
}
fn horizon(captured: &Captured) -> &MssqlCleanupHorizon {
    captured
        .records
        .iter()
        .find_map(|row| match &row.record {
            TelemetryRecord::Operational(row) => match &row.body {
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCleanupHorizon(horizon),
                )) => Some(horizon),
                _ => None,
            },
            _ => None,
        })
        .expect("original native horizon")
}
fn version_kibibytes(captured: &Captured) -> u64 {
    captured
        .records
        .iter()
        .find_map(|row| match &row.record {
            TelemetryRecord::Operational(row)
                if row.source == culprit_mssql::read_sources::resources::VERSION_STORE.id =>
            {
                match &row.body {
                    culprit_core::ObservationBody::CounterSample(counter) => counter.value.integer(),
                    _ => None,
                }
            }
            _ => None,
        })
        .expect("measured native version-store gauge")
}
fn source_session(captured: &Captured) -> &NativeActivityIdentity {
    let metrics = captured.manifest.read_metrics.as_ref().expect("original source metrics");
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlSessionReadWork(work),
    )) = metrics.native_session_work.as_deref().expect("native source-session facts")
    else {
        panic!()
    };
    assert_eq!(work.settlement, NativeReadSettlement::Quiescent);
    let interval = work.interval.as_ref().expect("native self-observation interval");
    assert_eq!(interval.initial.query_ordinal, 3);
    assert_eq!(interval.latest.as_ref().unwrap().query_ordinal, captured.manifest.source_queries);
    &interval.session
}
fn assert_same_source(before: &Captured, after: &Captured) -> Result<()> {
    assert_eq!(before.source()?.target, after.source()?.target);
    assert_eq!(before.source()?.partition, after.source()?.partition);
    assert!(
        ObservationBounds::new(
            &before.source()?.observation.snapshot().unwrap().observed_until,
            &after.source()?.observation.snapshot().unwrap().observed_from,
        )
        .is_some()
    );
    assert_eq!(source_session(before), source_session(after));
    Ok(())
}

fn report(captured: &Captured) -> Result<CleanupReport> {
    let native = captured
        .records
        .iter()
        .filter_map(|row| match &row.record {
            TelemetryRecord::Operational(row)
                if matches!(
                    row.body,
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlCleanupHorizon(_)
                    )) | culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(_)
                    ))
                ) =>
            {
                Some(row)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let sources = captured
        .source()?
        .observation
        .snapshot()
        .ok_or_else(invalid_data)?
        .sources
        .iter()
        .filter(|source| source.source != culprit_mssql::read_sources::resources::VERSION_STORE.id)
        .map(|source| SourceOutcome {
            source: culprit_model::SourceId::parse(&source.source).expect("a valid source identifier"),
            state: source.state,
            reason: None,
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::cleanup::explain(
        culprit_core::analysis::cleanup::CleanupEvidence { retention: None, native: &native },
        &sources,
    )
}

struct ExpectedWork {
    fixture_queries: u32,
    session_setups: u32,
    source_queries: u32,
    captures: usize,
}
impl ExpectedWork {
    fn total_queries(&self) -> u32 {
        // One reused source Stats setup plus the original owned-admission query and its setup.
        self.fixture_queries + self.session_setups + self.source_queries + 1 + 2
    }
}

async fn run_owned_case(
    receipt_name: &str,
    expected: ExpectedWork,
    work: impl AsyncFnOnce(&mut Fixture, &CancellationToken) -> Result<serde_json::Value>,
) {
    let directory = receipt_directory();
    let mut fixture = Fixture {
        native: CleanupFixture::open().await.unwrap(),
        retained_source_queries: 0,
        original_evidence: Vec::new(),
    };
    let cancellation = CancellationToken::new();
    let (expired, body) = finish_case(
        Instant::now() + CASE_TIMEOUT,
        &cancellation,
        AssertUnwindSafe(Box::pin(work(&mut fixture, &cancellation))).catch_unwind(),
    )
    .await;
    let cleanup = AssertUnwindSafe(Box::pin(fixture.native.cleanup())).catch_unwind().await;
    let control = fixture.native.work();
    let accounting_matches = control.queries == expected.fixture_queries
        && control.session_setups == expected.session_setups
        && control.connect_attempts == expected.session_setups
        && fixture.retained_source_queries == expected.source_queries
        && fixture.original_evidence.len() == expected.captures;
    let successful = matches!(&body, Ok(Ok(_))) && matches!(&cleanup, Ok(Ok(()))) && !expired && accounting_matches;
    let details = match &body {
        Ok(Ok(value)) => Some(value),
        _ => None,
    };
    save_cost_receipt(
        &directory,
        receipt_name,
        &json!({
            "successful":successful,"expired":expired,
            "fixture_query_attempts":control.queries,
            "retained_source_queries":fixture.retained_source_queries,
            "accounting_matches":accounting_matches,
            "confirmed_fixture_session_setup_dispatches":control.session_setups,
            "fixture_connect_attempts":control.connect_attempts,
            "fixture_connection_setup_uncertain":control.connect_attempts!=control.session_setups,
            "initial_admission_queries":1,"initial_admission_session_setup_dispatches":1,
            "setup_and_workload_separate_from_source":true,
            "successful_case_expected_fixture_queries":expected.fixture_queries,
            "successful_case_expected_fixture_session_setups":expected.session_setups,
            "successful_case_expected_total_sql_dispatches_including_admission_and_source":expected.total_queries(),
            "owned_database_removed":matches!(&cleanup,Ok(Ok(()))),
            "case_error":match &body{Ok(Err(error))=>Some(error.code),_=>None},
            "cleanup_error":match &cleanup{Ok(Err(error))=>Some(error.code),_=>None},
            "original_evidence":&fixture.original_evidence,
            "evidence":details,"cost_qualified":false,
        }),
    )
    .unwrap();
    match body {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => {
            result.unwrap();
        }
    }
    match cleanup {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => result.unwrap(),
    }
    assert_eq!(control.queries, expected.fixture_queries);
    assert_eq!(control.session_setups, expected.session_setups);
    assert_eq!(control.connect_attempts, expected.session_setups);
    assert_eq!(fixture.original_evidence.len(), expected.captures);
    assert_eq!(fixture.retained_source_queries, expected.source_queries);
    assert!(!expired, "owned original source and actors settled after the case deadline");
}

#[tokio::test]
#[ignore = "requires guarded nonce-owned loopback SQL Server with CULPRIT_SMOKE_OWNER, CULPRIT_SMOKE_DATABASE and private receipt directory"]
async fn owned_generator_and_original_snapshot_protector_have_distinct_cleanup_roles_until_protection_ends() {
    run_owned_case(
        "cleanup-generator-protector",
        ExpectedWork { fixture_queries: 13, session_setups: 4, source_queries: 33, captures: 3 },
        exercise,
    )
    .await;
}
