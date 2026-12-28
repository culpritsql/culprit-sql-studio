//! The actual shared Operational acquisition shape reaches a normal saved report through the existing owners.

use culprit_mssql::resources::memory_clerks::memory_clerk_candidate;
use culprit_protocol::provider_observation::ProviderReadKind;

use super::*;
use crate::capture_fixtures::memory_clerks::MemoryClerkCase;
use crate::capture_fixtures::memory_clerks::memory_clerk_evidence;
use culprit_core::Report;
use culprit_model::{
    SectionCell, SectionStatus,
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::SharedResourceKind,
    plan::digest,
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::LocalSnapshotAnalysis;

async fn capture(partial: bool) -> Captured {
    let (mut source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    if partial {
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        header.sources[0] =
            StateSourceCoverage::observed(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(), 2, false);
    }
    Captured::from_source("shop", source, rows).await
}
fn input<'a>(
    captured: &'a Captured,
    delivery: &'a OutboxDelivery,
    cancellation: &'a CancellationToken,
) -> CompletedCaptureScanInput<'a> {
    CompletedCaptureScanInput {
        analysis: CompletedCaptureAnalysis::new(crate::capture_fixtures::own_reports::memory_clerks::ANALYSIS),
        ..captured.input(delivery, cancellation)
    }
}
async fn analyze(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured.analyze(crate::capture_fixtures::own_reports::memory_clerks::ANALYSIS).await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!("clerk result") };
    result
}
fn assert_original(report: &Report, source: &CollectionDescription) {
    let read = culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::MemoryClerks).unwrap();
    assert!(read.is_valid());
    assert_eq!(&read.description, source);
    assert!(read.read_complete);
    assert_eq!(read.observations.len(), 3, "unrelated original Operational rows survive attachment");
    assert_eq!(read.captured_references().unwrap().len(), 3);
    let context = read.context().unwrap();
    assert!(matches!(&context.target, CollectionTarget::Shared(member) if member.kind == SharedResourceKind::Instance));
    assert!(matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    assert_eq!(context.observed_from, "2020-01-01T12:00:00.000000001Z");
    assert_ne!(context.observed_from, report.snapshot.taken_at);
    let view = report.sections.section("memory_clerks").unwrap();
    assert_eq!(view.value("source_rows").unwrap().shown(), "2");
    assert_eq!(view.header.observed_rows, Some(2));
    assert_eq!(view.value("observed_from").unwrap().shown(), context.observed_from);
    assert_eq!(view.body.entries[0].value("pages_kb").unwrap().shown(), "9007199254740993");
    assert_eq!(view.body.entries[0].value("shared_memory_reserved_kb"), Some(&SectionCell::Missing));
    let evidence = report.evidence.as_ref().unwrap().collected.as_deref().unwrap();
    assert_eq!(culprit_mssql::facts::scan::saved_section(evidence, LabelledSection::MemoryClerks), Some(read));
    assert!(
        report.snapshot.pressure.as_ref().is_none_or(|pressure| {
            pressure.native.resource_counters.as_deref().is_none_or(|sets| !sets.iter().any(memory_clerk_candidate))
        }),
        "captured rows are not copied into the unqualified live snapshot path"
    );
}

#[tokio::test]
async fn shared_clerk_originals_attach_after_shutdown_save_and_reanalyze_without_local_files() {
    let captured = capture(false).await;
    let source = captured.source().clone();
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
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
    let clerks = reports.requested.sections.section("memory_clerks").unwrap();
    assert_eq!(clerks.header.status, SectionStatus::Collected);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
    assert!(reports.populations.iter().all(|report| {
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::MemoryClerks).is_none()
            && report.sections.section("memory_clerks").is_none()
    }));
    let id = reports.requested.snapshot.id.clone();
    drop(captured);
    let reopened = workspace.reports().at("shop", &id).unwrap();
    assert_original(&reopened, &source);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1, "offline reread constructs no provider");
}

#[tokio::test]
async fn opaque_local_result_preserves_historical_shared_scope_when_current_database_identity_is_unknown() {
    let captured = capture(true).await;
    let mut batch = snapshots();
    batch.requested.identity = None;
    batch.requested.runtime_populations = None;
    batch.populations.clear();
    batch.catalog = None;
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let original = captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks),
        original,
    )
    .await
    .unwrap();
    assert_original(&report, captured.source());
    assert_eq!(report.sections.section("memory_clerks").unwrap().header.status, SectionStatus::Partial);
    assert!(report.snapshot.identity.is_none());
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn original_journal_connection_is_checked_before_a_scan_provider_is_constructed() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let captured = Captured::from_source("another-saved-connection", source, rows).await;
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    assert!(
        crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                input(&captured, &captured.outbox.delivery(), &CancellationToken::new(),),
                operation
            )
            .await)
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
}

async fn assert_retired_original_refused(
    workspace: &Workspace,
    state: &NativeState,
    captured: &Captured,
    held: LocalCaptureById,
) {
    // Admission must reject all three entry points before constructing the native provider.
    let attachment = mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks);
    let error = attach(workspace, "shop", attachment, held).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));

    let reader = OutboxLocalCaptureReader::delivery(
        captured.outbox.delivery(),
        CompletedCaptureBudget::default(),
        captured.roster.clone(),
    )
    .unwrap();
    let route = workspace.capture_local_scan("shop", attachment).unwrap();
    let guard = culprit_model::limits::OperationGuard::new(reader.timeout()).unwrap();
    let request = route.request(&captured.manifest.capture.observation_id, guard.handle());
    assert!(reader.analyze(request).await.is_err());

    let delivery = captured.outbox.delivery();
    let cancel = CancellationToken::new();
    let scan = crate::observed::run(workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_with_completed_capture("shop", &options(), input(captured, &delivery, &cancel), operation).await
    })
    .await;
    assert!(scan.is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
}

#[tokio::test]
async fn a_same_name_same_engine_replacement_cannot_attach_the_previous_rows_original() {
    let captured = capture(false).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let held = captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks)).await;
    let removed = workspace.connections().remove("shop").unwrap();
    assert!(removed.warning.is_none());
    removed.report_retirement.unwrap();
    workspace.connections().add(crate::observed::fixture_reader("shop", &engine_ids::MSSQL)).unwrap();
    let route = workspace
        .capture_local_scan("shop", mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks))
        .unwrap();
    assert_ne!(route.saved_id(), held.saved_id());
    assert_retired_original_refused(&workspace, &state, &captured, held).await;
}

#[tokio::test]
async fn editing_the_saved_generation_rejects_both_held_and_new_lookups_before_a_scan() {
    let captured = capture(false).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let held = captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks)).await;
    workspace.connections().set_environment("shop", culprit_model::Environment::Production).unwrap();
    let current = culprit_workspace::store::Store::new(workspace.paths()).get("shop").unwrap();
    assert_eq!(current.id, held.saved_id());
    assert_ne!(current.generation, captured.route.generation);
    assert_retired_original_refused(&workspace, &state, &captured, held).await;

    // A fresh capture on the edited row is valid and retains the native original.
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let fresh = captured.next(source, rows).await;
    let original = fresh.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks),
        original,
    )
    .await
    .unwrap();
    assert_original(&report, fresh.source());
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_opaque_result_cannot_be_reassigned_to_a_different_saved_connection() {
    let captured = capture(false).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks)).await;
    assert_mssql_capture_cannot_move(
        &workspace,
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks),
        original,
    )
    .await;
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn existing_captured_or_live_clerk_evidence_is_not_overwritten_or_merged() {
    for existing in ["captured", "live"] {
        let captured = capture(false).await;
        let mut batch = snapshots();
        if existing == "captured" {
            let read = captured
                .outbox
                .delivery()
                .completed_snapshot(
                    &captured.attempt,
                    SnapshotDataset::Operational,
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
                LabelledSection::MemoryClerks,
                Some(Box::new(read)),
            )
            .unwrap();
        } else {
            let TelemetryRecord::Operational(row) = &captured.rows[0] else { panic!() };
            let culprit_core::ObservationBody::CounterSet(set) = &row.body else { panic!() };
            batch
                .requested
                .pressure
                .get_or_insert_with(Default::default)
                .native
                .resource_counters
                .get_or_insert_with(Vec::new)
                .push(set.as_ref().clone());
        }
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
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)),
            "{existing}"
        );
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}

#[tokio::test]
async fn corrupt_cancelled_or_oversized_clerk_reads_refuse_before_native_work() {
    for refusal in ["body", "manifest", "cancelled", "bytes"] {
        let captured = capture(false).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let cancellation = CancellationToken::new();
        let delivery = captured.outbox.delivery();
        let mut request = input(&captured, &delivery, &cancellation);
        let mut attempt = captured.attempt.clone();
        match refusal {
            "body" => std::fs::write(captured.body(), b"{}\n").unwrap(),
            "manifest" => {
                attempt.manifest_sha256 = Some(digest(b"foreign manifest").into());
                request.attempt = &attempt;
            }
            "cancelled" => cancellation.cancel(),
            "bytes" => request.budget.max_bytes = 1,
            _ => unreachable!(),
        }
        assert!(
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| workspace
                .scan_with_completed_capture("shop", &options(), request, operation)
                .await)
            .await
            .is_err(),
            "{refusal}"
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 0, "{refusal}");
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}

#[tokio::test]
async fn unconfirmed_native_shutdown_cannot_publish_independent_clerk_input() {
    let captured = capture(false).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Unconfirmed);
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

struct WrongAnalysis(Mutex<Option<LocalCapturedAnalysis>>);
impl culprit_workspace::LocalCaptureReader for WrongAnalysis {
    fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> culprit_workspace::LocalCaptureTask<'a> {
        let result = self.0.lock().unwrap().take().unwrap();
        Box::pin(async move { Ok(result) })
    }
}

#[tokio::test]
async fn the_workspace_facade_rejects_a_different_family_returned_by_an_injected_reader() {
    let captured = capture(false).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original = analyze(&captured).await;
    let reader = WrongAnalysis(Mutex::new(Some(LocalCapturedAnalysis::Snapshot(original))));
    let guard = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
    let route = culprit_workspace::store::Store::new(workspace.paths()).get("shop").unwrap();
    let connections = workspace.connections();
    let selected = connections.select("shop").unwrap();
    let error = workspace
        .analyze_local_capture(
            &selected,
            &reader,
            LocalCaptureRequest {
                route: Some(LocalCaptureRoute { id: &route.id, generation: &route.generation }),
                connection: "shop",
                observation_id: &captured.manifest.capture.observation_id,
                analysis: LocalCaptureAnalysisKind::Engine(culprit_core::EngineReportKind::Mssql(
                    culprit_mssql::own_reports::MssqlReportKind::PageServerReads,
                )),
                operation: guard.handle(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}
