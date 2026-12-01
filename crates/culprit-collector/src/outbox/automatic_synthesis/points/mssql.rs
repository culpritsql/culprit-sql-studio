use super::PointFamily;
use culprit_core::telemetry::MssqlDataset;

pub(super) fn point_family(dataset: MssqlDataset) -> Option<PointFamily> {
    match dataset {
        MssqlDataset::DatabasePerformanceCounters | MssqlDataset::HyperscaleLogComponents => Some(PointFamily::Commit),
        _ => None,
    }
}
