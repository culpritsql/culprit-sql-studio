use super::PointFamily;
use culprit_core::telemetry::PostgresDataset;

pub(super) fn point_family(dataset: PostgresDataset) -> PointFamily {
    match dataset {
        PostgresDataset::TransactionMetadata => PointFamily::TransactionMetadata,
    }
}
