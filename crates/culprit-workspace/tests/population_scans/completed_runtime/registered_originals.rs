//! Exercise the local registration through its public saved-generation API and the durable report.
use super::*;
use crate::capture_fixtures::{
    cdc::{CdcCase, cdc_evidence},
    change_feed::{ChangeFeedCase, change_feed_evidence},
    managed_instance_resources::{ManagedInstanceResourceCase, managed_instance_resource_case},
    numa_nodes::{NumaNodeCase, numa_node_evidence},
    pool_settings::{PoolSettingsCase, pool_settings_evidence},
};
use culprit_core::Report;
use culprit_mssql::facts::scan as mssql;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{capture_history::RecordedRead, captured_snapshot::CapturedSnapshotOrigin};

async fn scan_and_replay(
    attachment: ScanAttachment,
    (source, rows): (CollectionDescription, Vec<TelemetryRecord>),
    original: impl Fn(&Report) -> (CollectionDescription, CapturedSnapshotOrigin),
) {
    let captured = Captured::from_source("shop", source.clone(), rows).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let local = captured.read(attachment).await;
    let report = attach(&workspace, "shop", attachment, local).await.unwrap();
    let (description, origin) = original(&report);
    assert_eq!(description, source);
    assert_eq!(origin.capture.capture, captured.attempt.capture);
    assert_eq!(Some(&origin.capture.manifest_sha256), captured.attempt.manifest_sha256.as_ref());
    let id = report.snapshot.id.clone();
    drop(captured);
    let replay = workspace.reports().at("shop", &id).unwrap();
    assert_eq!(original(&replay), (description, origin));
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

fn operational(originals: &[RecordedOperationalRead]) -> (CollectionDescription, CapturedSnapshotOrigin) {
    let [RecordedOperationalRead::Captured { read }] = originals else { panic!("expected one original") };
    (read.description.clone(), read.origin.clone())
}

#[tokio::test]
async fn registered_change_capture_families_persist_their_own_authenticated_original() {
    use culprit_mssql::own_reports::MssqlReportKind;
    for (attachment, family, source) in [
        (
            mssql_attachment(MssqlReportKind::Cdc),
            MssqlChangeCaptureFamily::Cdc,
            cdc_evidence(CdcCase::ErrorAndProgress),
        ),
        (
            mssql_attachment(MssqlReportKind::ChangeFeed),
            MssqlChangeCaptureFamily::ChangeFeed,
            change_feed_evidence(ChangeFeedCase::PartialErrors),
        ),
    ] {
        scan_and_replay(attachment, source, |report| {
            operational(mssql::change_capture_originals(&report.snapshot, family))
        })
        .await;
    }
}

#[tokio::test]
async fn another_registered_analysis_cannot_reuse_the_same_saved_receipt() {
    use culprit_mssql::own_reports::MssqlReportKind;
    let (source, rows) = cdc_evidence(CdcCase::ErrorAndProgress);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let local = captured.read(mssql_attachment(MssqlReportKind::Cdc)).await;
    let failure = attach(&workspace, "shop", mssql_attachment(MssqlReportKind::ChangeFeed), local).await.unwrap_err();
    assert_eq!(failure.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
}

#[tokio::test]
async fn registered_numa_selection_preserves_the_original_node_read() {
    use culprit_mssql::own_reports::MssqlReportKind;
    scan_and_replay(mssql_attachment(MssqlReportKind::NumaNodes), numa_node_evidence(NumaNodeCase::Exact), |report| {
        operational(&mssql::SavedOriginals::NumaNodes.copies(&report.snapshot))
    })
    .await;
}

#[tokio::test]
async fn registered_resource_and_settings_selections_preserve_their_distinct_receipts() {
    use culprit_mssql::own_reports::MssqlReportKind;
    scan_and_replay(
        mssql_attachment(MssqlReportKind::PoolSettings),
        pool_settings_evidence(PoolSettingsCase::Exact),
        |report| {
            let Some(RecordedPoolSettingsRead::Captured { read }) = mssql::pool_settings(&report.snapshot) else {
                panic!()
            };
            (read.description.clone(), read.origin.clone())
        },
    )
    .await;
    scan_and_replay(
        mssql_attachment(MssqlReportKind::ManagedInstanceResources),
        managed_instance_resource_case(ManagedInstanceResourceCase::Complete),
        |report| {
            let Some(RecordedRead::Captured { read }) = mssql::managed_instance_resources(&report.snapshot) else {
                panic!()
            };
            (read.description.clone(), read.origin.clone())
        },
    )
    .await;
}
