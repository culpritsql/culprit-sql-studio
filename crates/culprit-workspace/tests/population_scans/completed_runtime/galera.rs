use super::*;
use crate::capture_fixtures::galera::GaleraCase;
use crate::capture_fixtures::galera::galera_evidence;
use culprit_core::Report;
use culprit_model::coverage::SourceState;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::LocalSnapshotAnalysis;

async fn analyze(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured
        .analyze(LocalCaptureAnalysisKind::Mysql(culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera))
        .await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}

fn assert_original(report: &Report, source: &CollectionDescription) {
    let groups = culprit_core::facts::mysql::GALERA.copies(&report.snapshot);
    let [RecordedOperationalRead::Captured { read }] = groups.as_slice() else { panic!() };
    assert!(read.is_valid());
    assert_eq!(&read.description, source);
    let [group] = report.sections.galera().unwrap() else { panic!() };
    assert_eq!(group.original.as_ref().unwrap().context, read.context().unwrap());
    assert!(group.limitations.contains(&culprit_model::t!("view.galera.non_atomic")));
    assert_eq!(
        culprit_core::facts::mysql::GALERA.copies(report.evidence.as_ref().unwrap().collected.as_ref().unwrap()),
        culprit_core::facts::mysql::GALERA.copies(&report.snapshot)
    );
}
#[tokio::test]
async fn native_group_original_attaches_only_after_scan_settlement_and_replays_without_source_files_or_credentials() {
    for case in GaleraCase::ALL {
        let (source, rows) = galera_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(mysql_snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mysql(
                            culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera,
                        )),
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
        assert!(
            result.populations.iter().all(|report| culprit_core::facts::mysql::GALERA
                .iter(&report.snapshot)
                .next()
                .is_none()
                && report.sections.galera().is_none())
        );
        let expected = serde_json::to_value(result.requested.sections.galera()).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_original(&replay, &source);
        assert_eq!(serde_json::to_value(replay.sections.galera()).unwrap(), expected);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&replay)).unwrap(),
                "native",
                "galera"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn independently_scoped_groups_and_members_coexist_without_borrowing_current_scan_database_or_route() {
    let (source, rows) = galera_evidence(GaleraCase::Queued);
    let first = Captured::from_source("shop", source.clone(), rows).await;
    let mut batch = mysql_snapshots();
    let prior = analyze(&first).await;
    culprit_core::facts::mysql::GALERA.replace_for_test(
        &mut batch.requested,
        vec![RecordedOperationalRead::Captured { read: Box::new(prior.original().read().clone()) }],
    );
    let (mut next, rows) = galera_evidence(GaleraCase::Denied);
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = &mut next.partition else { panic!() };
    member.native.id = "other-original-observer".into();
    *epoch = Some("other-original-process".into());
    next.target = CollectionTarget::Shared(member.clone());
    let second = first.next(next.clone(), rows).await;
    let (_home, workspace, state) = second.workspace(batch, SourceShutdown::Quiescent);
    let original = second.read(ScanAttachment::GALERA).await;
    let report = attach(&workspace, "shop", ScanAttachment::GALERA, original).await.unwrap();
    let reports = report.sections.galera().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].original.as_ref().unwrap().context.partition, source.partition);
    assert_eq!(reports[1].original.as_ref().unwrap().context.partition, next.partition);
    assert_eq!(reports[1].original.as_ref().unwrap().context.target, next.target);
    assert_eq!(reports[1].sources[0].state, SourceState::Unavailable);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn wrong_saved_connection_cancelled_original_or_unconfirmed_scan_never_publishes_galera() {
    for cause in ["connection", "cancelled", "unconfirmed"] {
        let (source, rows) = galera_evidence(GaleraCase::Queued);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(
            mysql_snapshots(),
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
                            analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mysql(
                                culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera,
                            )),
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
            let original = captured.read(ScanAttachment::GALERA).await;
            attach(&workspace, if cause == "connection" { "foreign" } else { "shop" }, ScanAttachment::GALERA, original)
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
    let (source, rows) = galera_evidence(GaleraCase::Queued);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(mysql_snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(ScanAttachment::GALERA).await;
    let report = attach(&workspace, "shop", ScanAttachment::GALERA, original).await.unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(shared.sections.galera(), report.sections.galera());
    assert_eq!(
        culprit_core::facts::mysql::GALERA.copies(&shared.snapshot),
        culprit_core::facts::mysql::GALERA.copies(&report.snapshot)
    );
}
