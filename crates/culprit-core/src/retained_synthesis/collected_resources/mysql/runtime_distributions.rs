//! Reconstruct only exact authenticated population points, with no synthetic workload or cross-capture join.
use crate::collected_resource_analysis::CollectedRuntimeDistributionAnalysis;
use crate::retained_synthesis::collected_resources::*;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MysqlDataset;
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
            let crate::ObservationBody::RuntimeDistribution(point) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            if point.scope != crate::MeasurementScope::Database || !bounds.contains(&point.observed_at) {
                return Err(locate_error!(invalid()));
            }
        }
        sources.push(input.outcome(rows.len())?);
        observations.extend(rows);
    }
    let report = culprit_core::analysis::runtime_distributions::explain(&observations, &sources)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedRuntimeDistributionAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
