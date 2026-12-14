//! A database connection cannot stand in for the hosting resource of a retained OOM buffer.
use super::super::{CapturedState, Result, remap_integrity};
use crate::{
    facts::{EngineFact, native_failure_rows},
    telemetry::{CollectionDescription, NativeDataset, SnapshotDataset, StateSnapshotDescription},
};
use culprit_model::{SharedResourceIdentity, locate_error};
use culprit_mssql::memory_failures::MemoryFailureSnapshot;
use culprit_mssql_portable::capture::MssqlDataset;

pub(in super::super) struct MemoryBuffer<'a> {
    header: &'a StateSnapshotDescription,
    resource: &'a SharedResourceIdentity,
}

impl<'a> MemoryBuffer<'a> {
    pub(in super::super) fn bind(source: &'a CollectionDescription) -> Option<Self> {
        let header = source.observation.snapshot()?;
        if header.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures)) {
            return None;
        }
        let resource = MemoryFailureSnapshot::retained_resource(&source.target)?;
        Some(Self { header, resource })
    }

    pub(in super::super) fn replay(self, input: CapturedState<'_>) -> Result<MemoryFailureSnapshot> {
        let name = input.coverage.source.clone();
        let failures = native_failure_rows(input.coverage, input.into_rows(), |fact| {
            let EngineFact::Mssql(native) = fact else { return None };
            native.memory_failure_point()
        })?;
        MemoryFailureSnapshot::from_observations(
            name,
            self.header.observed_from.clone(),
            self.header.observed_until.clone(),
            self.resource.clone(),
            failures,
        )
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
    }
}
