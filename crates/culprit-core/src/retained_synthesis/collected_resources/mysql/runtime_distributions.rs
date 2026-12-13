//! Reconstruct only exact authenticated population points, with no synthetic workload or cross-capture join.
use crate::collected_resource_analysis::CollectedRuntimeDistributionAnalysis;
use crate::retained_synthesis::collected_resources::*;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;

pub fn runtime_distributions(capture: &EvidenceCapture) -> Result<CollectedRuntimeDistributionAnalysis> {
    let inputs = CapturedState::sources(
        capture,
        SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::RuntimeDistributions)),
    )?;
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for input in inputs {
        input.database()?;
        let bounds = input.bounds()?;
        let rows = input.rows();
        for row in rows {
            let crate::ObservationBody::RuntimeDistribution(point) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            culprit_mysql_knowledge::synthesis::verify_runtime_distribution_bounds(&bounds, point)?;
        }
        sources.push(input.outcome()?);
        observations.extend(input.into_rows());
    }
    let report = culprit_core::analysis::runtime_distributions::explain(&observations, &sources)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedRuntimeDistributionAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
