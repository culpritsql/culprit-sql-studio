//! Original component captures use the existing verified local reader and one normal scan owner.

use super::*;
use crate::capture_fixtures::hyperscale_log_components::hyperscale_log_component_evidence_cases;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    identity::DatabaseLocation,
    plan::digest,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SourceShutdown};

async fn capture(case: usize) -> Captured {
    let (mut source, rows) = hyperscale_log_component_evidence_cases().remove(case);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.database = snapshots().requested.server.database;
    Captured::from_source("shop", source, rows).await
}
fn input<'a>(
    captured: &'a Captured,
    delivery: &'a OutboxDelivery,
    cancellation: &'a CancellationToken,
) -> CompletedCaptureScanInput<'a> {
    CompletedCaptureScanInput {
        analysis: CompletedCaptureAnalysis::new(
            crate::capture_fixtures::own_reports::hyperscale_log_components::ANALYSIS,
        ),
        ..captured.input(delivery, cancellation)
    }
}
fn assert_original(report: &culprit_core::Report, source: &CollectionDescription) {
    let read =
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::HyperscaleLogComponents).unwrap();
    assert!(read.is_valid());
    assert!(read.read_complete);
    assert_eq!(&read.description, source);
    assert_eq!(read.context().unwrap(), source.snapshot_read_context().unwrap());
    let native = &source.observation.snapshot().unwrap().sources[0];
    let view = report.sections.section("hyperscale_log_components").unwrap();
    assert_eq!(view.header.sources[0].source.as_str(), native.source);
    assert_eq!(view.header.sources[0].state, Some(native.state));
    if native.state != culprit_model::SourceState::Unavailable {
        assert_eq!(view.value("source_rows"), Some(&culprit_model::Counter::new(native.records.into()).into()));
        assert_eq!(view.header.observed_rows, Some(native.records));
    }
    assert_eq!(view.value("observed_until").unwrap().shown(), "2026-11-18T12:00:00.000000009Z");
    assert_ne!(view.value("observed_until").unwrap().shown(), report.snapshot.taken_at);
    if let Some(point) = view.body.entries.first() {
        assert_eq!(view.value("configured_max_log_rate_bps").unwrap().shown(), "9007199254740995 B/s");
        for (key, value) in [
            ("current_max_log_rate_bps", "9007199254740993 B/s"),
            ("catchup_rate_bps", "0 B/s"),
            ("catchup_distance_bytes", "9223372036854775807 B"),
            ("last_reported_time_without_offset", "2026-11-18T12:00:00.003"),
        ] {
            assert_eq!(point.value(key).unwrap().shown(), value);
        }
    }
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(
            report.evidence.as_ref().unwrap().collected.as_deref().unwrap(),
            LabelledSection::HyperscaleLogComponents,
        ),
        Some(read)
    );
}
#[tokio::test]
async fn one_completed_component_capture_attaches_once_after_shutdown_and_replays_with_original_receipts() {
    for case in [0, 2, 3, 4] {
        let captured = capture(case).await;
        let source = captured.source().clone();
        let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
        let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    input(&captured, &captured.outbox.delivery(), &CancellationToken::new()),
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        assert_original(&reports.requested, &source);
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        assert!(reports.populations.iter().all(|report| {
            report.sections.section("hyperscale_log_components").is_none()
                && culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::HyperscaleLogComponents)
                    .is_none()
        }));
        let read = culprit_mssql::facts::scan::saved_section(
            &reports.requested.snapshot,
            LabelledSection::HyperscaleLogComponents,
        )
        .unwrap();
        let references = read.captured_references().unwrap();
        for (ordinal, reference) in references.iter().enumerate() {
            assert_eq!(reference.row_ordinal, ordinal as u32);
            let export =
                ExportedRecord::new(&source, &captured.manifest.capture, captured.rows[ordinal].clone()).unwrap();
            let expected = DiagnosticEvidenceRef::from_export(
                &source,
                captured.attempt.manifest_sha256.as_deref().unwrap(),
                &export,
                ordinal as u32,
            )
            .unwrap();
            assert_eq!(reference, &expected);
        }
        let id = reports.requested.snapshot.id.clone();
        let original = read.clone();
        drop(captured);
        let reopened = workspace.reports().at("shop", &id).unwrap();
        assert_original(&reopened, &source);
        assert_eq!(
            culprit_mssql::facts::scan::saved_section(&reopened.snapshot, LabelledSection::HyperscaleLogComponents),
            Some(&original)
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1, "replay constructs no source");
    }
}
#[tokio::test]
async fn opaque_component_result_allows_a_known_native_alias_but_not_a_foreign_connection() {
    let captured = capture(0).await;
    let mut batch = captured.batch();
    // All snapshots in one native acquisition describe its current route; the earlier capture stays unchanged.
    for snapshot in std::iter::once(&mut batch.requested).chain(batch.populations.iter_mut()) {
        let database = snapshot.identity.as_mut().unwrap();
        database.database = "renamed".into();
        database.location = DatabaseLocation::Server { host: "alias.invalid".into(), port: 1444, instance: None };
        snapshot.server.database = "renamed".into();
    }
    batch.validate(&options()).unwrap();
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents),
        original,
    )
    .await
    .unwrap();
    assert_original(&report, captured.source());
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents)).await;
    assert_mssql_capture_cannot_move(
        &workspace,
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents),
        original,
    )
    .await;
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn unproven_or_contradictory_current_database_cannot_receive_historical_component_facts() {
    for change in ["unknown", "foreign", "missing", "engine", "identity-label"] {
        let captured = capture(0).await;
        let mut batch = captured.batch();
        match change {
            "unknown" => batch.requested.identity.as_mut().unwrap().incarnation = None,
            "foreign" => batch.requested.identity.as_mut().unwrap().incarnation = Some("replacement-database".into()),
            "missing" => batch.requested.identity = None,
            "engine" => {
                batch.requested.identity.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::POSTGRES
            }
            "identity-label" => batch.requested.identity.as_mut().unwrap().database = "wrong-database".into(),
            _ => unreachable!(),
        }
        let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
        assert!(
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    input(&captured, &captured.outbox.delivery(), &CancellationToken::new()),
                    operation
                )
                .await)
            .await
            .is_err(),
            "{change}"
        );
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
#[tokio::test]
async fn an_existing_requested_component_population_is_never_overwritten() {
    let captured = capture(0).await;
    let mut batch = captured.batch();
    let read = captured
        .outbox
        .delivery()
        .completed_snapshot(
            &captured.attempt,
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_operational_read()
        .unwrap()
        .into_read();
    culprit_mssql::facts::scan::set_saved_section(
        &mut batch.requested,
        LabelledSection::HyperscaleLogComponents,
        Some(Box::new(read)),
    )
    .unwrap();
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                input(&captured, &captured.outbox.delivery(), &CancellationToken::new()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
}
#[tokio::test]
async fn component_capture_tamper_connection_cancel_and_local_bounds_refuse_before_native_work() {
    for failure in ["body", "manifest", "cancel", "bytes", "connection"] {
        let captured = capture(0).await;
        let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Quiescent);
        let cancellation = CancellationToken::new();
        let delivery = captured.outbox.delivery();
        let mut request = input(&captured, &delivery, &cancellation);
        let mut attempt = captured.attempt.clone();
        match failure {
            "body" => std::fs::write(captured.body(), b"{}\n").unwrap(),
            "manifest" => {
                attempt.manifest_sha256 = Some(digest(b"foreign").into());
                request.attempt = &attempt;
            }
            "cancel" => cancellation.cancel(),
            "bytes" => request.budget.max_bytes = 1,
            "connection" => {}
            _ => unreachable!(),
        }
        let connection = if failure == "connection" { "another-saved-connection" } else { "shop" };
        assert!(
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| workspace
                .scan_with_completed_capture(connection, &options(), request, operation)
                .await)
            .await
            .is_err(),
            "{failure}"
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
#[tokio::test]
async fn unconfirmed_native_scan_cannot_publish_the_independent_component_original() {
    let captured = capture(0).await;
    let (_home, workspace, state) = captured.workspace(captured.batch(), SourceShutdown::Unconfirmed);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                input(&captured, &captured.outbox.delivery(), &CancellationToken::new()),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
}
