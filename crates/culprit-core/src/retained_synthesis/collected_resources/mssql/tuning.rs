//! Tuning points explain independent native state, without attaching a neighboring workload or live definition.

use crate::collected_resource_analysis::CollectedTuningAnalysis;
use crate::retained_synthesis::collected_resources::*;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::identity::SharedResourceKind;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourcePartition;

pub fn tuning(capture: &EvidenceCapture) -> Result<CollectedTuningAnalysis> {
    if matches!(capture.source().partition, SourcePartition::InstanceLocal { .. }) {
        let original = capture.source().snapshot_read_context()?;
        if original.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || !original.has_qualified_local_owner()
            || !matches!(original.partition,SourcePartition::InstanceLocal{member:Some(ref member),..} if member.kind==SharedResourceKind::Instance)
        {
            return Err(locate_error!(invalid()));
        }
    }
    let inputs = CapturedRows::<TuningObservation>::sources(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Tuning)),
    )?;
    let mut observations = Vec::new();
    let mut sources = Vec::new();
    for input in inputs {
        input.database()?;
        input.bounds()?;
        sources.push(input.outcome()?);
        observations.extend(input.into_rows());
    }
    let report = culprit_core::analysis::tuning::explain(&observations, &sources)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedTuningAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
