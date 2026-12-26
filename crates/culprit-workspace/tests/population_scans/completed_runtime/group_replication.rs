use super::*;
use crate::capture_fixtures::group_replication::GroupReplicationCase;
use crate::capture_fixtures::group_replication::group_replication_evidence;
use culprit_core::{EngineReport, EngineReportKind, Observation, Report, SnapshotDraft};
use culprit_model::{MeasurementScope, coverage::SourceState, identity::NativeIdentity};
use culprit_mysql_knowledge::{
    facts::{MysqlFact, rows::FactIn},
    own_reports::{MysqlReport, MysqlReportKind},
    replication_reports::group_replication::GroupReplicationReport,
};
use culprit_protocol::own_scan::ScanFacts;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::LocalSnapshotAnalysis;

const OWN: EngineReportKind = EngineReportKind::Mysql(MysqlReportKind::GroupReplication);
const KIND: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(OWN);
const ATTACHMENT: ScanAttachment = ScanAttachment::own(OWN);

fn copies(scan: &SnapshotDraft) -> Vec<RecordedOperationalRead> {
    let facts = ScanFacts::<FactIn<Observation>>::facts(scan);
    facts
        .filter_map(|fact| if let MysqlFact::GroupReplication(read) = fact { Some(read.clone()) } else { None })
        .collect()
}

fn section(report: &Report) -> Option<&Vec<GroupReplicationReport>> {
    report.sections.engine_reports().find_map(|own| {
        if let EngineReport::Mysql(MysqlReport::GroupReplication(reports)) = own { Some(reports) } else { None }
    })
}

async fn analyze(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured.analyze(KIND).await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}

fn assert_original(report: &Report, source: &CollectionDescription) {
    let groups = copies(&report.snapshot);
    let [RecordedOperationalRead::Captured { read }] = groups.as_slice() else { panic!() };
    assert!(read.is_valid());
    assert_eq!(&read.description, source);
    let [group] = section(report).unwrap().as_slice() else { panic!() };
    assert_eq!(group.original.as_ref().unwrap().context, read.context().unwrap());
    assert!(group.limitations.contains(&culprit_model::t!("view.group_replication.limit.history")));
    assert_eq!(copies(report.evidence.as_ref().unwrap().collected.as_ref().unwrap()), copies(&report.snapshot));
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
                        analysis: CompletedCaptureAnalysis::new(KIND),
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
            result.populations.iter().all(|report| copies(&report.snapshot).is_empty() && section(report).is_none())
        );
        let expected = serde_json::to_value(section(&result.requested)).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_original(&replay, &source);
        assert_eq!(serde_json::to_value(section(&replay)).unwrap(), expected);
        assert_eq!(displayed_own(&replay, "mysql", "group_replication"), expected);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn independently_scoped_groups_and_members_coexist_without_borrowing_current_scan_database_or_route() {
    let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let first = Captured::from_source("shop", source.clone(), rows).await;
    let mut batch = mysql_snapshots();
    let prior = analyze(&first).await;
    batch.requested.add(
        "an earlier scan",
        MeasurementScope::Server,
        FactIn::<Observation>::GroupReplication(RecordedOperationalRead::Captured {
            read: Box::new(prior.original().read().clone()),
        }),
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
    let original = second.read(ATTACHMENT).await;
    let report = attach(&workspace, "shop", ATTACHMENT, original).await.unwrap();
    let reports = section(&report).unwrap();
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
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
                workspace
                    .scan_with_completed_capture(
                        "shop",
                        &options(),
                        CompletedCaptureScanInput {
                            analysis: CompletedCaptureAnalysis::new(KIND),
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
            let original = captured.read(ATTACHMENT).await;
            attach(&workspace, if cause == "connection" { "foreign" } else { "shop" }, ATTACHMENT, original).await
        };
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.factories.load(Ordering::SeqCst), usize::from(cause == "unconfirmed"));
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
#[tokio::test]
async fn a_shared_scan_keeps_the_captured_read_and_what_it_says() {
    let (source, rows) = group_replication_evidence(GroupReplicationCase::Queued);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(mysql_snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(ATTACHMENT).await;
    let report = attach(&workspace, "shop", ATTACHMENT, original).await.unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(section(&shared), section(&report));
    assert_eq!(copies(&shared.snapshot), copies(&report.snapshot));
}

/// A read of a member that failed, of a group and of a node, and a scan that keeps both.
#[test]
fn reads_of_a_member_stay_with_a_scan_of_the_same_engine() {
    use culprit_mysql_knowledge::{group_replication::MYSQL_GROUP_REPLICATION_SOURCE, reads::sources::CLUSTER_HEALTH};
    use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};

    let with_both = |json: &str| {
        let mut scan: SnapshotDraft = serde_json::from_str(json).unwrap();
        let failed = |reason| RecordedOperationalRead::Unavailable { reason };
        let node = failed(culprit_model::message!("view.galera.invalid"));
        scan.add(CLUSTER_HEALTH.name, MeasurementScope::Server, FactIn::<Observation>::Galera(node));
        let group = failed(culprit_model::message!("view.group_replication.invalid"));
        scan.add(
            MYSQL_GROUP_REPLICATION_SOURCE,
            MeasurementScope::Server,
            FactIn::<Observation>::GroupReplication(group),
        );
        scan
    };
    let both = culprit_portable_roster::builtin_subset(&[POSTGRES, MYSQL]).unwrap();
    let analyzed =
        |scan, engine| culprit_core::analysis::analyze_admitted(scan, &[], &both, both.require(&engine).unwrap());
    let own = with_both(include_str!("../../../../../fixtures/mysql-demo.json"));
    let report = analyzed(own.clone(), MYSQL).unwrap();
    let [EngineReport::Mysql(MysqlReport::GroupReplication(group)), EngineReport::Mysql(MysqlReport::Galera(node))] =
        report.sections.engine_reports().collect::<Vec<_>>()[..]
    else {
        panic!("both reports of MySQL, in the order that it chose")
    };
    assert_eq!(node[0].sources[0].state, SourceState::Unavailable);
    assert_eq!(group[0].sources[0].state, SourceState::Unavailable);

    let without_mysql = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&own, &without_mysql).err(),
        Some(without_mysql.resolve(&MYSQL).unwrap_err())
    );

    let foreign = with_both(include_str!("../../../../../fixtures/postgres-demo.json"));
    assert!(foreign.checked_pair().is_err());
    assert!(analyzed(foreign, POSTGRES).is_err());
}
