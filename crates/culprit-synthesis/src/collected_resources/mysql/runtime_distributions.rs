//! Reconstruct only exact authenticated population points, with no synthetic workload or cross-capture join.
use crate::collected_resources::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedRuntimeDistributionAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MysqlDataset;
use culprit_model::locate_error;

pub fn runtime_distributions(capture: &EvidenceCapture) -> Result<CollectedRuntimeDistributionAnalysis> {
    let inputs = CapturedState::sources(capture, SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions))?;
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for input in inputs {
        input.database()?;
        let bounds = input.bounds()?;
        let rows = input.rows()?;
        for row in &rows {
            let culprit_core::ObservationBody::RuntimeDistribution(point) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            if point.scope != culprit_core::MeasurementScope::Database || !bounds.contains(&point.observed_at) {
                return Err(locate_error!(invalid()));
            }
        }
        sources.push(input.outcome(rows.len())?);
        observations.extend(rows);
    }
    let report = culprit_checks::runtime_distributions::explain(&observations, &sources)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedRuntimeDistributionAnalysis { context: crate::collected_context::from_capture(capture), report })
}
