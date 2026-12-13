use super::*;
use crate::capture_fixtures::group_replication::GroupReplicationCase;
use crate::capture_fixtures::group_replication::group_replication_evidence;
use culprit_core::Report;
use culprit_model::{coverage::SourceState, identity::NativeIdentity};
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::LocalSnapshotAnalysis;

async fn analyze(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured
        .analyze(LocalCaptureAnalysisKind::Mysql(
            culprit_core::local_capture_analysis::MysqlCaptureAnalysis::GroupReplication,
        ))
        .await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}

fn assert_original(report: &Report, source: &CollectionDescription) {
    let groups = culprit_core::facts::mysql::GROUP_REPLICATION.copies(&report.snapshot);
    let [RecordedOperationalRead::Captured { read }] = groups.as_slice() else { panic!() };
    assert!(read.is_valid());
    assert_eq!(&read.description, source);
    let [group] = report.sections.group_replication().unwrap() else { panic!() };
    assert_eq!(group.original.as_ref().unwrap().context, read.context().unwrap());
    assert!(group.limitations.contains(&culprit_model::t!("view.group_replication.limit.history")));
    assert_eq!(
        culprit_core::facts::mysql::GROUP_REPLICATION
            .copies(report.evidence.as_ref().unwrap().collected.as_ref().unwrap()),
        culprit_core::facts::mysql::GROUP_REPLICATION.copies(&report.snapshot)
    );
}
#[tokio::test]
async fn native_group_original_attaches_only_after_scan_settlement_and_replays_without_source_files_or_credentials() {
    for case in GroupReplicationCase::ALL {
        let (source, rows) = group_replication_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(mysql_snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mysql(
                            culprit_core::local_capture_analysis::MysqlCaptureAnalysis::GroupReplication,
                        )),
                        ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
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
            result.populations.iter().all(|report| culprit_core::facts::mysql::GROUP_REPLICATION
                .iter(&report.snapshot)
                .next()
                .is_none()
                && report.sections.group_replication().is_none())
        );
        let expected = serde_json::to_value(result.requested.sections.group_replication()).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_original(&replay, &source);
        assert_eq!(serde_json::to_value(replay.sections.group_replication()).unwrap(), expected);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&replay)).unwrap(),
                "native",
                "group_replication"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn independently_scoped_groups_and_members_coexist_without_borrowing_current_scan_database_or_route() {
    let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let first = Captured::from_source("shop", source.clone(), rows).await;
    let mut batch = mysql_snapshots();
    let prior = analyze(&first).await;
    culprit_core::facts::mysql::GROUP_REPLICATION.replace_for_test(
        &mut batch.requested,
        vec![RecordedOperationalRead::Captured { read: Box::new(prior.original().read().clone()) }],
    );
    let (mut next, rows) = group_replication_evidence(GroupReplicationCase::StatisticsDenied);
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = &mut next.partition else { panic!() };
    let other_server = "cccccccc-0000-4000-8000-000000000003";
    member.native = NativeIdentity::new(other_server);
    member.namespace = NativeIdentity::new("mysql-server").qualified("server_uuid", other_server);
    *epoch = Some("other-original-process".into());
    next.target = CollectionTarget::Shared(member.clone());
    let second = first.next(next.clone(), rows).await;
    let (_home, workspace, state) = second.workspace(batch, SourceShutdown::Quiescent);
    let original = second.read(ScanAttachment::GROUP_REPLICATION).await;
    let report = attach(&workspace, "shop", ScanAttachment::GROUP_REPLICATION, original).await.unwrap();
    let reports = report.sections.group_replication().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].original.as_ref().unwrap().context.partition, source.partition);
    assert_eq!(reports[1].original.as_ref().unwrap().context.partition, next.partition);
    assert_eq!(reports[1].original.as_ref().unwrap().context.target, next.target);
    assert_eq!(reports[1].sources[1].state, SourceState::Unavailable);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn wrong_saved_connection_cancelled_original_or_unconfirmed_scan_never_publishes_group_replication() {
    for cause in ["connection", "cancelled", "unconfirmed"] {
        let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(
            mysql_snapshots(),
            if cause == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent },
        );
        let result = if cause == "cancelled" {
            let cancellation = CollectionCancellation::default();
            cancellation.cancel();
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
                workspace
                    .scan_with_completed_capture(
                        "shop",
                        &options(),
                        CompletedCaptureScanInput {
                            analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mysql(
                                culprit_core::local_capture_analysis::MysqlCaptureAnalysis::GroupReplication,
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
            let original = captured.read(ScanAttachment::GROUP_REPLICATION).await;
            attach(
                &workspace,
                if cause == "connection" { "foreign" } else { "shop" },
                ScanAttachment::GROUP_REPLICATION,
                original,
            )
            .await
        };
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.factories.load(Ordering::SeqCst), usize::from(cause == "unconfirmed"));
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}
#[tokio::test]
async fn sharing_reanalysis_keeps_each_unavailable_original_status_without_native_owner_or_measurements() {
    let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(mysql_snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(ScanAttachment::GROUP_REPLICATION).await;
    let report = attach(&workspace, "shop", ScanAttachment::GROUP_REPLICATION, original).await.unwrap();
    let roster = workspace.roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&report.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    let replay = culprit_core::analysis::analyze_admitted(
        serde_json::from_slice(&serde_json::to_vec(&shared).unwrap()).unwrap(),
        &[],
        roster,
        owner,
    )
    .unwrap();
    assert_eq!(replay.sections.group_replication().unwrap().len(), 1);
    assert!(replay.sections.group_replication().unwrap()[0].original.is_none());
    assert_eq!(replay.sections.group_replication().unwrap()[0].sources[0].state, SourceState::Unavailable);
    assert_eq!(replay.sections.group_replication().unwrap()[0].native_rows, None);
    assert!(replay.sections.group_replication().unwrap()[0].entries.is_empty());
    assert!(matches!(
        culprit_core::facts::mysql::GROUP_REPLICATION.copies(&replay.snapshot).as_slice(),
        [RecordedOperationalRead::Unavailable { .. }]
    ));
    let text = serde_json::to_string(&culprit_core::facts::mysql::GROUP_REPLICATION.copies(&replay.snapshot)).unwrap();
    for private in [
        "9007199254740993",
        "aaaaaaaa-0000-4000-8000-000000000001",
        "bbbbbbbb-0000-4000-8000-000000000002",
        "private-observer-process-canary",
        "manifest_sha256",
    ] {
        assert!(!text.contains(private), "{private}");
    }
}
