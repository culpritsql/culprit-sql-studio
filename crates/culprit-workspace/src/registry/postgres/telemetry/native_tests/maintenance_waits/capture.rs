use super::super::retained_activity::Original;
use super::*;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use tokio_util::sync::CancellationToken;

pub(super) async fn progress(
    specification: &ConnectionSpec,
    original: &Original,
    cancellation: &CancellationToken,
) -> owned_fixture::Captured {
    owned_fixture::capture(
        specification,
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                original.focus.clone(),
            ),
            budget: culprit_postgres_provider::capture::progress_budget(&CollectionBudget::default()),
        },
        cancellation,
    )
    .await
}
