use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, invalid, mssql_pool_current_authority,
};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::identity::SharedResourceKind;
use culprit_model::locate_error;
use culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE;
use culprit_mssql::resources::instance::report::InstanceResourceReport;
use culprit_mssql_portable::capture::MssqlDataset;

/// An independent original shared-instance point. This does not imply pressure on the selected database.
pub fn instance_resources(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<InstanceResourceReport>>> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    let report = match dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)) => {
            let original =
                crate::retained_synthesis::collected_resources::references::operational_read(capture, dataset)?;
            crate::analysis::instance_resources::explain_captured(&original)?
        }
        SnapshotDataset::Operational | SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)) => {
            explain_rows(capture, dataset)?
        }
        _ => return Err(DeliveryProblem::UnsupportedSchema.error()),
    };
    Ok(capture.with_report(Box::new(report)))
}

fn explain_rows(capture: &EvidenceCapture, dataset: SnapshotDataset) -> Result<InstanceResourceReport> {
    let inputs = CapturedState::sources(capture, dataset)?;
    let pool = mssql_pool_current_authority(capture.source())?.is_some_and(|authority| authority.native.is_some());
    if !pool {
        if dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)) {
            for input in &inputs {
                input.shared(&[SharedResourceKind::Instance])?;
            }
        } else {
            inputs
                .iter()
                .find(|input| input.coverage.source == INSTANCE_RESOURCES_SOURCE)
                .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?
                .shared(&[SharedResourceKind::Instance])?;
        }
    }

    let rows = inputs.iter().flat_map(|input| input.rows().iter().copied());
    let report =
        crate::analysis::instance_resources::explain_source(capture.source(), rows, capture.is_read_complete());
    if pool { report } else { report.map_err(|cause| remap_integrity(&cause, |error| locate_error!(error))) }
}

/// Both arguments are authenticated originals; no imported scalar or DTO asserts a measured pair.
pub fn process_cpu_interval(
    first: &EvidenceCapture,
    second: &EvidenceCapture,
) -> Result<culprit_mssql::resources::instance::report::ProcessCpuIntervalReport> {
    let first = crate::retained_synthesis::collected_resources::references::operational_read(
        first,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
    )?;
    let second = crate::retained_synthesis::collected_resources::references::operational_read(
        second,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
    )?;
    culprit_core::analysis::instance_resources::compare_cpu_originals(&first, &second)
}
