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
use culprit_mssql::resources::instance::report::process_cpu::interval::compare_cpu_originals;
use culprit_mssql_portable::capture::MssqlDataset;

/// An independent original shared-instance point. This does not imply pressure on the selected database.
pub fn instance_resources(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<InstanceResourceReport>>> {
    instance_resources_impl(capture, None)
}

pub fn instance_resources_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<InstanceResourceReport>>> {
    instance_resources_impl(capture, Some(roster))
}

fn instance_resources_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedResourceAnalysis<Box<InstanceResourceReport>>> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    let report = match dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)) => {
            let original = CapturedState::reconstruct_selected(capture, dataset)?;
            if let Some(roster) = roster {
                roster.require(&capture.source().target.engine())?;
                culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
            }
            crate::analysis::instance_resources::explain_verified(&original)?
        }
        SnapshotDataset::Operational | SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)) => {
            let report = explain_rows(capture, dataset)?;
            if let Some(roster) = roster {
                roster.require(&capture.source().target.engine())?;
                culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
            }
            report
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
    process_cpu_interval_impl(first, second, None)
}

pub fn process_cpu_interval_in(
    first: &EvidenceCapture,
    second: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<culprit_mssql::resources::instance::report::ProcessCpuIntervalReport> {
    process_cpu_interval_impl(first, second, Some(roster))
}

fn process_cpu_interval_impl(
    first: &EvidenceCapture,
    second: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<culprit_mssql::resources::instance::report::ProcessCpuIntervalReport> {
    let first_read = CapturedState::reconstruct_selected(
        first,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
    )?;
    let second_read = CapturedState::reconstruct_selected(
        second,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
    )?;
    if let Some(roster) = roster {
        roster.require(&first.source().target.engine())?;
        roster.require(&second.source().target.engine())?;
        culprit_evidence::original_projection::admit_captures_in([first, second], roster)?;
    }
    compare_cpu_originals(first_read.as_read(), second_read.as_read())
}
