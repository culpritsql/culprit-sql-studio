use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, invalid, mssql_pool_current_authority,
};
use crate::collected_resource_analysis::CollectedInstanceResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::identity::SharedResourceKind;
use culprit_model::locate_error;
use culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn instance_resources(capture: &EvidenceCapture) -> Result<CollectedInstanceResourceAnalysis> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    if dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu) {
        let original = crate::retained_synthesis::collected_resources::references::operational_read(capture, dataset)?;
        let report = culprit_core::analysis::instance_resources::explain_captured(&original)?;
        return Ok(CollectedInstanceResourceAnalysis {
            context: culprit_evidence::original_projection::context::from_capture(capture),
            report: Box::new(report),
        });
    }
    if !matches!(dataset, SnapshotDataset::Operational | SnapshotDataset::Mssql(MssqlDataset::NumaNodes)) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let inputs = CapturedState::sources(capture, dataset)?;
    if mssql_pool_current_authority(capture.source())?.is_some_and(|authority| authority.native.is_some()) {
        let rows = inputs
            .iter()
            .map(|input| input.rows())
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let report = culprit_core::analysis::instance_resources::explain_source(
            capture.source(),
            &rows,
            capture.is_read_complete(),
        )?;
        return Ok(CollectedInstanceResourceAnalysis {
            context: culprit_evidence::original_projection::context::from_capture(capture),
            report: Box::new(report),
        });
    }
    if dataset == SnapshotDataset::Mssql(MssqlDataset::NumaNodes) {
        for input in &inputs {
            input.shared(&[SharedResourceKind::Instance])?;
        }
        let rows = inputs
            .iter()
            .map(|input| input.rows())
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let report = culprit_core::analysis::instance_resources::explain_source(
            capture.source(),
            &rows,
            capture.is_read_complete(),
        )
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
        return Ok(CollectedInstanceResourceAnalysis {
            context: culprit_evidence::original_projection::context::from_capture(capture),
            report: Box::new(report),
        });
    }
    let input = inputs
        .iter()
        .find(|input| input.coverage.source == INSTANCE_RESOURCES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    input.shared(&[SharedResourceKind::Instance])?;
    let mut rows = Vec::new();
    for input in inputs.iter().filter(|input| {
        matches!(
            input.coverage.source.as_str(),
            INSTANCE_RESOURCES_SOURCE | crate::source_id::PROCESSOR_TOPOLOGY | crate::source_id::SCHEDULERS
        )
    }) {
        rows.extend(input.rows()?.into_iter().cloned());
    }
    let report =
        culprit_core::analysis::instance_resources::explain_source(capture.source(), &rows, capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedInstanceResourceAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}

/// Both arguments are authenticated originals; no imported scalar or DTO asserts a measured pair.
pub fn process_cpu_interval(
    first: &EvidenceCapture,
    second: &EvidenceCapture,
) -> Result<culprit_mssql::resources::instance::report::ProcessCpuIntervalReport> {
    let first = crate::retained_synthesis::collected_resources::references::operational_read(
        first,
        SnapshotDataset::Mssql(MssqlDataset::ProcessCpu),
    )?;
    let second = crate::retained_synthesis::collected_resources::references::operational_read(
        second,
        SnapshotDataset::Mssql(MssqlDataset::ProcessCpu),
    )?;
    culprit_core::analysis::instance_resources::compare_cpu_originals(&first, &second)
}
