//! Native acceptance invokes the same eventual production catalog after deliberate local policy promotion.

use super::super::profile_native_tests::{Factory, admission, specification};
use super::*;
use culprit_admission::SourceGate;
use culprit_model::{error_detail::CollectionStop, plan::digest, time::ObservationBounds};
use culprit_native_collector::collector::{
    capture::{self},
    outbox::Outbox,
};
use culprit_postgres_provider::{PostgresProvider, native_test_support::inspection};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, OutboxLimits, SourceShutdown, TelemetryRange,
    connection::ConnectionSpec,
};

use crate::{TelemetryProvider, TelemetryRequest};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;

fn request() -> CollectionRequest {
    let native_entries =
        Read::Page(PageRead::StatementCounters).bounded(&CollectionBudget::upper_limits()).max_snapshot_rows;
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
        budget: Read::Page(PageRead::StatementCounters).bounded(&CollectionBudget {
            max_snapshot_rows: native_entries,
            page_rows: 20,
            page_bytes: 32 * 1024,
            max_pages: native_entries,
            ..Default::default()
        }),
    }
}
/// The server, once it has forgotten the statements of the tests before. These tests read all of them in small pages. The
/// statement that the fixture itself recorded stays, because another test looks for it.
async fn fresh_server(cancellation: &CancellationToken) -> ConnectionSpec {
    static FORGOTTEN: OnceCell<()> = OnceCell::const_new();
    let spec = specification(cancellation).await;
    FORGOTTEN
        .get_or_init(|| async {
            let provider = PostgresProvider::new(&spec).unwrap();
            let connector = inspection::held_connector(&provider).clone();
            let owner = connector.connect_unconfigured().await.unwrap().into_fixture_client();
            owner
                .batch_execute(
                    "SELECT public.pg_stat_statements_reset(userid, dbid, queryid)
                     FROM public.pg_stat_statements WHERE query NOT LIKE '%public.smoke_rows%'",
                )
                .await
                .unwrap();
            // The number of columns makes a statement another one, so these fill a few pages.
            for columns in 1..=60 {
                owner.batch_execute(&format!("SELECT {}", vec!["1"; columns].join(","))).await.unwrap();
            }
        })
        .await;
    spec
}

#[tokio::test]
#[ignore = "requires the nonce-owned PG18/pgss1.12 fixture and deliberate normal counter policy promotion"]
async fn owned_counter_profile_seals_exact_native_points_with_six_actual_phases_and_no_query_text() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let cancellation = CancellationToken::new();
    let spec = fresh_server(&cancellation).await;
    let request = request();
    let factory = Factory {
        provider: crate::postgres::PostgresBinding::new(&spec).unwrap(),
        admission: admission(&request, Arc::new(AtomicBool::new(true))),
    };
    let root = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        culprit_native_collector::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let completed =
        culprit_postgres_provider::native_test_support::case::finish(Duration::from_secs(30), &cancellation, async {
            let mut lease = outbox.reserve("owned-counter-profile", &request).await.unwrap();
            let identity = lease.identity().clone();
            let output = lease.directory().to_owned();
            let manifest = capture::collect(
                &SourceGate::default(),
                &factory,
                request.clone(),
                &output,
                identity.clone(),
                &cancellation,
                Some(&mut lease),
            )
            .await
            .unwrap();
            assert_eq!(manifest.status, CollectionStatus::Complete);
            assert_eq!(factory.provider.source_shutdown(), SourceShutdown::Quiescent);
            lease.finish().await.unwrap();
            (outbox.verify(&identity.observation_id).await.unwrap(), output)
        })
        .await;
    assert!(!completed.deadline_reached);
    let (manifest, output) = completed.value;
    assert_eq!(manifest.source_queries, 6, "SET1 +metadata/member2 +text-disabled counters1 +metadata/member2");
    assert!(manifest.references.complete);
    assert!(
        manifest
            .files
            .iter()
            .all(|file| u64::from(file.bytes) <= u64::from(file.pages) * u64::from(request.budget.page_bytes)),
        "the canonical writer admitted every actual page under its byte cap"
    );
    let description = manifest.description.as_ref().unwrap();
    let context = description.observation.snapshot_acquisition_context().unwrap();
    assert_eq!(description.partition, context.partition);
    assert!(context.has_qualified_local_owner());
    assert!(context.database_writable.is_some());
    assert!(description.target.database().unwrap().incarnation.is_none());
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).unwrap();
    let metrics = manifest.read_metrics.as_ref().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(metrics.templates.iter().map(|template| template.completed_tasks).sum::<u32>(), 6);
    let mut observations = Vec::new();
    let (mut listed, mut all) = (0, None);
    for file in &manifest.files {
        let bytes = std::fs::read(output.join(&file.file)).unwrap();
        assert_eq!(file.sha256.as_deref(), Some(digest(&bytes).as_str()));
        assert_eq!(u64::from(file.bytes), bytes.len() as u64);
        assert!(bytes.ends_with(b"\n"));
        for line in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
            let row: ExportedRecord = serde_json::from_slice(line).unwrap();
            assert_eq!(row.capture, manifest.capture);
            assert_eq!(
                row,
                ExportedRecord::new_in(
                    description,
                    &manifest.capture,
                    row.record.clone(),
                    roster.require(&description.target.engine()).unwrap()
                )
                .unwrap()
            );
            let TelemetryRecord::Operational(observation) = row.record else { panic!("counter point only") };
            match &observation.body {
                culprit_core::ObservationBody::StatementCounterBlock(block) => {
                    listed += block.samples.len();
                    for sample in &block.samples {
                        assert!(bounds.contains(sample.observed_at.as_str()));
                        assert!(matches!(sample.reset, culprit_model::time::ResetMarker::At(_)));
                        for name in ["userid", "toplevel", "stats_since", "postmaster_started_at"] {
                            assert!(sample.identity.qualifiers.contains_key(name), "{name}");
                        }
                        assert_eq!(sample.member, None);
                        assert_eq!(sample.scope, culprit_model::MeasurementScope::Database);
                    }
                }
                culprit_core::ObservationBody::StatementPopulation(population) => {
                    assert!(bounds.contains(population.observed_at.as_str()));
                    assert_eq!(population.scope, culprit_model::MeasurementScope::Database);
                    assert!(all.replace(population.statements as usize).is_none(), "one record counts them all");
                }
                _ => panic!("no SQL or synthetic runtime"),
            }
            observations.push(observation);
        }
    }
    assert!(listed > 0 && all.is_some_and(|all| listed <= all), "{listed} of {all:?} statements are listed");
    let counters =
        culprit_core::telemetry::SourceObservation::statement_counter_snapshot(description, observations).unwrap();
    assert!(counters.is_valid());
    assert_eq!(counters.context.as_deref(), Some(context));
    assert_eq!(description.observation.range().unwrap(), TelemetryRange::Current);
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
}
#[tokio::test]
#[ignore = "requires the nonce-owned PG18/pgss1.12 fixture and deliberate normal counter policy promotion"]
async fn owned_counter_caller_five_and_retirement_never_repair_incomplete_native_ownership() {
    let cancellation = CancellationToken::new();
    let spec = fresh_server(&cancellation).await;
    let mut limited = request();
    limited.budget.max_queries = 5;
    let factory = Factory {
        provider: crate::postgres::PostgresBinding::new(&spec).unwrap(),
        admission: admission(&limited, Arc::new(AtomicBool::new(true))),
    };
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("limited");
    let completed = culprit_postgres_provider::native_test_support::case::finish(
        Duration::from_secs(30),
        &cancellation,
        capture::collect_once(&SourceGate::default(), &factory, limited, &path, &cancellation),
    )
    .await;
    assert!(!completed.deadline_reached);
    match completed.value {
        Ok(manifest) => assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::QueryLimit)),
        Err(error) => assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit),
    }
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(path.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.source_queries, 5);
    assert!(manifest.description.as_ref().unwrap().observation.snapshot_acquisition_context().is_none());
    assert_eq!(factory.provider.source_shutdown(), SourceShutdown::Quiescent);
    let mut byte_limited = request();
    byte_limited.budget.page_bytes = 1024;
    byte_limited.budget.total_bytes = 1024;
    byte_limited.budget.max_sql_bytes = 1024;
    byte_limited.budget.max_plan_bytes = 1024;
    let byte_factory = Factory {
        provider: crate::postgres::PostgresBinding::new(&spec).unwrap(),
        admission: admission(&byte_limited, Arc::new(AtomicBool::new(true))),
    };
    let byte_path = root.path().join("byte-limited");
    let completed = culprit_postgres_provider::native_test_support::case::finish(
        Duration::from_secs(30),
        &cancellation,
        capture::collect_once(&SourceGate::default(), &byte_factory, byte_limited, &byte_path, &cancellation),
    )
    .await;
    assert!(!completed.deadline_reached);
    match completed.value {
        Ok(manifest) => assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::ByteLimit)),
        Err(error) => assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit),
    }
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(byte_path.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::ByteLimit));
    assert!(!manifest.references.complete);
    assert!(
        manifest.description.as_ref().is_none_or(|source| source.observation.snapshot_acquisition_context().is_none())
    );
    assert_eq!(byte_factory.provider.source_shutdown(), SourceShutdown::Quiescent);
    let active = Arc::new(AtomicBool::new(true));
    let request = request();
    let provider = crate::postgres::PostgresBinding::new(&spec).unwrap();
    let mut source = provider
        .telemetry_source(TelemetryRequest::Profiled {
            request: &request,
            profile: &admission(&request, active.clone()),
        })
        .unwrap();
    active.store(false, std::sync::atomic::Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

use crate::ScanSource as _;
