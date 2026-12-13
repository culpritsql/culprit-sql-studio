use super::super::retained_activity::Original;
use super::*;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::cancellation::CollectionCancellation;

pub(super) async fn progress(
    specification: &ConnectionSpec,
    original: &Original,
    cancellation: &CollectionCancellation,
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
