use super::*;
use crate::capture_fixtures::own_reports;
use crate::capture_fixtures::table_memory::TableMemoryCase;
use crate::capture_fixtures::table_memory::table_memory_evidence;
use culprit_core::Report;
use culprit_model::{coverage::SourceState, identity::DatabaseLocation};
use culprit_mssql::operations::table_memory::TableMemoryReport;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::LocalSnapshotAnalysis;
async fn analyze(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured.analyze(own_reports::table_memory::ANALYSIS).await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}
fn reports(report: &Report) -> &[TableMemoryReport] {
    own_reports::table_memory::section(&report.sections).unwrap()
}
fn assert_original(report: &Report, source: &CollectionDescription) {
    let memories = culprit_mssql::facts::scan::SavedOriginals::TableMemory.copies(&report.snapshot);
    let [RecordedOperationalRead::Captured { read }] = memories.as_slice() else { panic!() };
    assert!(read.is_valid());
    assert_eq!(&read.description, source);
    assert_eq!(reports(report)[0].original.as_ref().unwrap().context, read.context().unwrap());
    assert_eq!(reports(report)[0].source.state, source.observation.snapshot().unwrap().sources[0].state);
    assert!(reports(report)[0].limitations.contains(&culprit_model::t!("view.table_memory.limit.historical")));
    assert_eq!(
        culprit_mssql::facts::scan::SavedOriginals::TableMemory
            .copies(report.evidence.as_ref().unwrap().collected.as_deref().unwrap()),
        culprit_mssql::facts::scan::SavedOriginals::TableMemory.copies(&report.snapshot)
    );
}
#[tokio::test]
async fn selected_table_memory_attaches_after_native_shutdown_and_replays_without_original_files_or_credentials() {
    for case in TableMemoryCase::ALL {
        let (source, rows) = table_memory_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(own_reports::table_memory::ANALYSIS),
                        ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        assert_original(&result.requested, &source);
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        assert!(result.populations.iter().all(|report| {
            culprit_mssql::facts::scan::SavedOriginals::TableMemory.iter(&report.snapshot).next().is_none()
                && own_reports::table_memory::section(&report.sections).is_none()
        }));
        let expected = serde_json::to_value(own_reports::table_memory::section(&result.requested.sections)).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_original(&replay, &source);
        assert_eq!(serde_json::to_value(own_reports::table_memory::section(&replay.sections)).unwrap(), expected);
        assert_eq!(displayed_own(&replay, "mssql", "table_memory"), expected);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn distinct_table_incarnations_members_and_captures_coexist_without_current_name_or_database_join() {
    for changed in ["new-capture", "object", "creation", "member", "route"] {
        let (source, rows) = table_memory_evidence(TableMemoryCase::Exact);
        let first = Captured::from_source("shop", source, rows).await;
        let (mut source, mut rows) = table_memory_evidence(TableMemoryCase::Partial);
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::TableMemoryScope {
                    target,
                    ..
                })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        if changed == "object" {
            target.object_id += 1;
        }
        if changed == "creation" {
            target.created_without_offset = "2020-01-01T00:00:00.0000000".into();
        }
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlTableMemory(point),
        )) = &mut row.body
        else {
            panic!()
        };
        point.table = target.as_ref().clone();
        row.key = point.key().unwrap();
        if changed == "member" {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
            member.native.id = "original-other-member".into();
        }
        if changed == "route" {
            let CollectionTarget::Database(database) = &mut source.target else { panic!() };
            database.database = "old-database".into();
            database.location =
                DatabaseLocation::Server { host: "old-route.invalid".into(), port: 1444, instance: None };
        }
        let second = first.next(source.clone(), rows).await;
        let mut batch = snapshots();
        let first_analysis = analyze(&first).await;
        culprit_mssql::facts::scan::SavedOriginals::TableMemory.replace_for_test(
            &mut batch.requested,
            vec![RecordedOperationalRead::Captured { read: Box::new(first_analysis.original().read().clone()) }],
        );
        let (_home, workspace, state) = second.workspace(batch, SourceShutdown::Quiescent);
        let second_analysis =
            second.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory)).await;
        let report = attach(
            &workspace,
            "shop",
            mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory),
            second_analysis,
        )
        .await
        .unwrap();
        assert_eq!(culprit_mssql::facts::scan::SavedOriginals::TableMemory.iter(&report.snapshot).count(), 2);
        assert_eq!(reports(&report).len(), 2);
        assert_eq!(reports(&report)[1].original.as_ref().unwrap().context.partition, source.partition);
        assert_eq!(reports(&report)[1].original.as_ref().unwrap().context.target, source.target);
        assert_eq!(reports(&report)[1].source.state, SourceState::Partial);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        assert!(report.findings.iter().all(|finding| finding.check != "table-memory"));
    }
}
#[tokio::test]
async fn wrong_saved_connection_cancelled_original_or_unconfirmed_scan_never_publishes_table_memory() {
    for cause in ["connection", "cancelled", "unconfirmed"] {
        let (source, rows) = table_memory_evidence(TableMemoryCase::Exact);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(
            snapshots(),
            if cause == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent },
        );
        let result = if cause == "cancelled" {
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
                workspace
                    .scan_with_completed_capture(
                        "shop",
                        &options(),
                        CompletedCaptureScanInput {
                            analysis: CompletedCaptureAnalysis::new(own_reports::table_memory::ANALYSIS),
                            ..captured.input(&captured.outbox.delivery(), &cancellation)
                        },
                        operation,
                    )
                    .await
            })
            .await
        } else {
            workspace
                .connections()
                .add(crate::observed::fixture_reader("foreign", &captured.source().target.engine()))
                .unwrap();
            let original =
                captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory)).await;
            attach(
                &workspace,
                if cause == "connection" { "foreign" } else { "shop" },
                mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory),
                original,
            )
            .await
        };
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.factories.load(Ordering::SeqCst), usize::from(cause == "unconfirmed"));
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
#[tokio::test]
async fn a_shared_scan_keeps_the_captured_read_and_what_it_says() {
    let (source, rows) = table_memory_evidence(TableMemoryCase::Exact);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TableMemory),
        original,
    )
    .await
    .unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(
        own_reports::table_memory::section(&shared.sections),
        own_reports::table_memory::section(&report.sections),
    );
    assert_eq!(
        culprit_mssql::facts::scan::SavedOriginals::TableMemory.copies(&shared.snapshot),
        culprit_mssql::facts::scan::SavedOriginals::TableMemory.copies(&report.snapshot)
    );
}
