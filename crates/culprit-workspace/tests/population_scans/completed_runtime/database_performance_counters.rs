//! Original database counter populations attach after the one native scan owner settles; no counter query is added.

use super::*;
use crate::capture_fixtures::performance_counters::PerformanceCounterCase;
use crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase as Case;
use crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence;
use crate::capture_fixtures::performance_counters::performance_counter_evidence;
use culprit_core::Report;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{
    coverage::SourceState,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::{DatabaseIdentity, DatabaseLocation},
    plan::digest,
};
use culprit_mssql::resources::performance::report::PerformanceCounterReport;
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation as Population;
use culprit_portable_roster::engine_ids;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};

fn with_shared_counters() -> PopulationSnapshots {
    let mut batch = snapshots();
    let (_, rows) = performance_counter_evidence(PerformanceCounterCase::Exact);
    let sets = rows
        .into_iter()
        .filter_map(|row| match row {
            TelemetryRecord::Operational(culprit_core::Observation {
                source,
                body: culprit_core::ObservationBody::CounterSet(set),
                ..
            }) if source == culprit_core::source_id::PERFORMANCE_COUNTERS => Some(*set),
            _ => None,
        })
        .collect();
    batch.requested.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(sets);
    batch.requested.sources.retain(|source| source.source != culprit_core::source_id::PERFORMANCE_COUNTERS);
    batch.requested.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_core::source_id::PERFORMANCE_COUNTERS)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    batch
}
fn selected(report: &Report) -> &PerformanceCounterReport {
    report
        .sections
        .performance_counters()
        .unwrap_or_default()
        .iter()
        .find(|report| report.population == Population::SelectedDatabase)
        .unwrap()
}
fn original(report: &Report) -> &CapturedOperationalRead {
    let Some(RecordedOperationalRead::Captured { read }) =
        culprit_core::facts::mssql::database_performance_counters(&report.snapshot)
    else {
        panic!("the exact captured original must remain retained")
    };
    read
}
fn assert_original(report: &Report, source: &CollectionDescription) {
    let read = original(report);
    assert!(read.is_valid() && read.read_complete);
    assert_eq!(&read.description, source);
    assert_eq!(read.captured_references().unwrap().len(), read.observations.len());
    let context = read.context().unwrap();
    assert_eq!(selected(report).context.as_ref().unwrap().native(), Some(&context));
    assert_eq!(selected(report).database.as_deref(), Some("shop"));
    assert_eq!(selected(report).native_database_id.as_deref(), Some("7"));
    assert_eq!(selected(report).native_observations, Some(source.observation.snapshot().unwrap().records));
    assert_eq!(context.database_writable, Some(true));
    assert!(source.target.database().unwrap().incarnation.is_none(), "no global namespace is invented");
    assert_ne!(context.observed_from, report.snapshot.taken_at);
    assert!(selected(report).limitations.contains(&culprit_model::t!("view.performance_counters.limit.historical")));
    assert_eq!(
        culprit_core::facts::mssql::database_performance_counters(
            report.evidence.as_ref().unwrap().collected.as_ref().unwrap()
        ),
        culprit_core::facts::mssql::database_performance_counters(&report.snapshot),
    );
}

#[tokio::test]
async fn scoped_counter_populations_attach_once_after_shutdown_and_replay_after_original_files_disappear() {
    for case in Case::ALL {
        let (source, rows) = database_performance_counter_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(with_shared_counters(), SourceShutdown::Quiescent);
        let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::from_dataset(
                            culprit_core::LocalCaptureAnalysisKind::Mssql(
                                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
                            ),
                            culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                                culprit_mssql_portable::capture::MssqlDataset::DatabasePerformanceCounters,
                            )),
                        ),
                        ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        assert_original(&reports.requested, &source);
        assert_eq!(reports.requested.sections.performance_counters().unwrap().len(), 2);
        let shared = &reports.requested.sections.performance_counters().unwrap()[0];
        assert_eq!(shared.population, Population::SharedServer);
        assert_eq!(shared.native_database_id, None);
        assert_eq!(shared.native_counter_rows, Some(11));
        assert_eq!(shared.source_state, Some(SourceState::Collected));
        let database = selected(&reports.requested);
        assert_eq!(database.source_state, Some(source.observation.snapshot().unwrap().sources[0].state));
        assert_eq!(
            database.observed_counter_rows,
            if case == Case::Denied {
                0
            } else if case == Case::Partial {
                2
            } else {
                3
            }
        );
        assert!(database.ratios.is_none());
        assert!(reports.populations.iter().all(|report| {
            culprit_core::facts::mssql::database_performance_counters(&report.snapshot).is_none()
                && report
                    .sections
                    .performance_counters()
                    .unwrap_or_default()
                    .iter()
                    .all(|report| report.population != Population::SelectedDatabase)
        }));
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        let id = reports.requested.snapshot.id.clone();
        let expected = serde_json::to_value(reports.requested.sections.performance_counters().unwrap()).unwrap();
        drop(captured);
        let restored = workspace.reports().at("shop", &id).unwrap();
        assert_original(&restored, &source);
        assert_eq!(
            serde_json::to_value(restored.sections.performance_counters().unwrap_or_default()).unwrap(),
            expected
        );
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&restored)).unwrap(),
                "native",
                "performance_counters"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn saved_connection_association_never_borrows_current_database_route_member_or_host_time() {
    for changed in ["route", "database", "member", "unknown-current"] {
        let (mut source, rows) = database_performance_counter_evidence(Case::Exact);
        if changed == "route" {
            let CollectionTarget::Database(database) = &mut source.target else { panic!() };
            database.location =
                DatabaseLocation::Server { host: "old-route.invalid".into(), port: 1444, instance: None };
        }
        if changed == "member" {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
            member.native.id = "another-original-member".into();
        }
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let mut batch = with_shared_counters();
        if changed == "database" {
            let current =
                DatabaseIdentity::server(engine_ids::MSSQL, "current-database", "current-route.invalid", 1433, None);
            for snapshot in std::iter::once(&mut batch.requested).chain(batch.populations.iter_mut()) {
                snapshot.server.database = current.database.clone();
                snapshot.bind_identity(current.clone());
            }
        } else if changed == "unknown-current" {
            batch.requested.identity = None;
            // An unidentified current scan cannot assert that several runtime populations share a database.
            batch.requested.runtime_populations = None;
            batch.populations.clear();
            batch.catalog = None;
        }
        batch.validate(&options()).expect("the current native population fixture must remain coherent");
        let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
        let analysis = captured.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
        let report = attach(&workspace, "shop", ScanAttachment::DATABASE_PERFORMANCE_COUNTERS, analysis)
            .await
            .unwrap_or_else(|error| panic!("{changed}: {error:?}"));
        assert_original(&report, &source);
        assert_eq!(selected(&report).context.as_ref().unwrap().native().unwrap().partition, source.partition);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn wrong_saved_connection_or_shared_counter_dataset_refuses_before_the_native_scan() {
    for wrong in ["connection", "dataset"] {
        let (source, rows) = if wrong == "connection" {
            database_performance_counter_evidence(Case::Exact)
        } else {
            performance_counter_evidence(PerformanceCounterCase::Exact)
        };
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(with_shared_counters(), SourceShutdown::Quiescent);
        workspace
            .connections()
            .add(crate::observed::fixture_reader("foreign-connection", &captured.source().target.engine()))
            .unwrap();
        let analysis = captured.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
        let result = attach(
            &workspace,
            if wrong == "connection" { "foreign-connection" } else { "shop" },
            ScanAttachment::DATABASE_PERFORMANCE_COUNTERS,
            analysis,
        )
        .await;
        assert!(result.is_err(), "{wrong}");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn conflict_or_unconfirmed_scan_shutdown_cannot_publish_a_counter_attachment() {
    for conflict in [true, false] {
        let (source, rows) = database_performance_counter_evidence(Case::Exact);
        let captured = Captured::from_source("shop", source, rows).await;
        let mut batch = with_shared_counters();
        if conflict {
            culprit_core::facts::mssql::set_database_performance_counters(
                &mut batch.requested,
                Some(RecordedOperationalRead::Unavailable {
                    reason: culprit_model::message!("view.performance_counters.invalid"),
                }),
            )
            .unwrap();
        }
        let (_home, workspace, state) =
            captured.workspace(batch, if conflict { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed });
        let analysis = captured.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
        let error =
            attach(&workspace, "shop", ScanAttachment::DATABASE_PERFORMANCE_COUNTERS, analysis).await.unwrap_err();
        if conflict {
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        } else {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        }
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn sharing_keeps_an_independent_typed_database_gap_and_the_shared_population() {
    let (source, rows) = database_performance_counter_evidence(Case::Exact);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(with_shared_counters(), SourceShutdown::Quiescent);
    let analysis = captured.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
    let report = attach(&workspace, "shop", ScanAttachment::DATABASE_PERFORMANCE_COUNTERS, analysis).await.unwrap();
    let roster = workspace.roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&report.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        culprit_core::facts::mssql::database_performance_counters(&shared),
        Some(RecordedOperationalRead::Unavailable { .. })
    ));
    let reparsed: Snapshot = serde_json::from_slice(&serde_json::to_vec(&shared).unwrap()).unwrap();
    let replay = culprit_core::analysis::analyze_admitted(reparsed, &[], roster, owner).unwrap();
    assert_eq!(replay.sections.performance_counters().unwrap().len(), 2);
    assert_eq!(replay.sections.performance_counters().unwrap()[0].population, Population::SharedServer);
    assert_eq!(replay.sections.performance_counters().unwrap()[0].source_state, Some(SourceState::Collected));
    assert_eq!(selected(&replay).population, Population::SelectedDatabase);
    assert_eq!(selected(&replay).source_state, Some(SourceState::Unavailable));
    assert!(selected(&replay).context.is_none() && selected(&replay).native_database_id.is_none());
    assert!(selected(&replay).entries.is_empty());
    let text = serde_json::to_string(&shared).unwrap();
    for private in [
        "private-database-guid-canary",
        "private-fork-guid-canary",
        "private-file-guid-canary",
        "private-process-canary",
        "private-member-canary",
    ] {
        assert!(!text.contains(private), "{private}");
    }
    assert_eq!(
        culprit_core::facts::mssql::database_performance_counters(
            &culprit_core::redact::redact_snapshot_in(
                &culprit_core::ResolvedSnapshot::open(&shared, roster, owner).unwrap()
            )
            .unwrap()
        ),
        culprit_core::facts::mssql::database_performance_counters(&shared),
    );
}

#[tokio::test]
async fn cancelled_local_verification_or_foreign_capture_receipt_cannot_open_the_native_scan() {
    for cause in ["cancelled", "receipt"] {
        let (source, rows) = database_performance_counter_evidence(Case::Exact);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(with_shared_counters(), SourceShutdown::Quiescent);
        let cancellation = CollectionCancellation::default();
        let mut attempt = captured.attempt.clone();
        if cause == "cancelled" {
            cancellation.cancel();
        } else {
            attempt.manifest_sha256 = Some(digest(b"foreign-original-manifest"));
        }
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        delivery: &captured.outbox.delivery(),
                        analysis: CompletedCaptureAnalysis::from_dataset(
                            culprit_core::LocalCaptureAnalysisKind::Mssql(
                                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
                            ),
                            culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                                culprit_mssql_portable::capture::MssqlDataset::DatabasePerformanceCounters,
                            )),
                        ),
                        attempt: &attempt,
                        budget: CompletedCaptureBudget::default(),
                        cancellation: &cancellation,
                    },
                    operation,
                )
                .await
        })
        .await;
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn saved_common_inputs_replay_independently_of_selected_database_counters_and_withdraw_on_sharing() {
    use crate::capture_fixtures::performance_counters::common::CommonPerformanceCounterCase;
    use crate::capture_fixtures::performance_counters::common::common_performance_counter_evidence;
    let (source, rows) = database_performance_counter_evidence(Case::Exact);
    let captured = Captured::from_source("shop", source, rows).await;
    let mut batch = with_shared_counters();
    let (_, rows) = common_performance_counter_evidence(CommonPerformanceCounterCase::Observed);
    let sets = rows
        .into_iter()
        .filter_map(|row| match row {
            TelemetryRecord::Operational(culprit_core::Observation {
                source,
                body: culprit_core::ObservationBody::CounterSet(set),
                ..
            }) if source == culprit_core::source_id::PERFORMANCE_COUNTERS => Some(*set),
            _ => None,
        })
        .collect();
    batch.requested.pressure.as_mut().unwrap().native.resource_counters = Some(sets);
    batch
        .requested
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_core::source_id::PERFORMANCE_COUNTERS)
        .unwrap()
        .state = SourceState::Partial;
    let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
    let analysis = captured.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
    let report = attach(&workspace, "shop", ScanAttachment::DATABASE_PERFORMANCE_COUNTERS, analysis).await.unwrap();
    let shared = &report.sections.performance_counters().unwrap_or_default()[0];
    assert_eq!(shared.source_state, Some(SourceState::Partial));
    assert!(shared.context.is_none(), "scan points cannot borrow the selected capture's original clock or owner");
    assert!(
        shared.entries.iter().any(|entry| entry.field == "common_tempdb_free" && entry.raw_value == "9007199254740993")
    );
    let expected = serde_json::to_value(report.sections.performance_counters().unwrap_or_default()).unwrap();
    let id = report.snapshot.id.clone();
    drop(captured);
    let restored = workspace.reports().at("shop", &id).unwrap();
    assert_eq!(serde_json::to_value(restored.sections.performance_counters().unwrap_or_default()).unwrap(), expected);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1, "offline replay does not open a provider");
    let roster = workspace.roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let shared_snapshot = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&restored.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    let replay = culprit_core::analysis::analyze_admitted(shared_snapshot, &[], roster, owner).unwrap();
    assert!(replay.sections.performance_counters().unwrap()[0].fields_withheld);
    assert!(replay.sections.performance_counters().unwrap()[0].entries.is_empty());
    assert_eq!(selected(&replay).source_state, Some(SourceState::Unavailable));
    assert!(selected(&replay).entries.is_empty());
}
