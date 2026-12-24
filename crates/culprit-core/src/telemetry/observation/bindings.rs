//! Bind the protocol's native admission rules to the installed capture types.
use crate::telemetry::{
    ActivityRequestFocus, CurrentRequestWorkProfile, FocusedRequestResult, NativeDataset, NativeSettingsContext,
    SnapshotDataset, StateSnapshotDescription,
};
use culprit_model::{EngineId, Result};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SourcePartition,
    source_observation::{AcquisitionPolicy, RequestReceipt},
};

impl AcquisitionPolicy<NativeSettingsContext> for NativeDataset {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription) -> bool {
        super::super::state::local_resource_read(snapshot).is_some()
    }
    fn accepts_local_catalog(dataset: SnapshotDataset, execution: &NativeReadContext) -> bool {
        use culprit_mssql::dataset::LocalResourceRead;
        dataset.try_map_native(NativeDataset::mssql).and_then(LocalResourceRead::for_dataset).is_some_and(|read| {
            read == LocalResourceRead::Catalog && read.accepts_partition(&execution.target, &execution.partition)
        })
    }
    fn owns_database_replication(engine: &EngineId) -> bool {
        <dyn crate::NativeReplication>::for_engine(engine).known_property().is_some()
    }
    fn settings_partition<'a>(
        execution: &'a NativeReadContext,
        settings: &NativeSettingsContext,
    ) -> Option<&'a SourcePartition> {
        let engine = execution.target.engine();
        let local = crate::engines::native_spec_for_id(&engine).settings()?.uses_execution_partition();
        settings.is_valid_for(engine).then_some(if local { &execution.partition } else { &SourcePartition::Target })
    }
}

impl RequestReceipt<SnapshotDataset, CurrentRequestWorkProfile> for FocusedRequestResult {
    fn focus_key(&self) -> Result<Option<String>> {
        self.focus.as_deref().map(ActivityRequestFocus::key).transpose()
    }
    fn accepts_header(&self, snapshot: &StateSnapshotDescription, profile: Option<&CurrentRequestWorkProfile>) -> bool {
        self.is_valid_header(snapshot)
            && profile.is_none_or(|profile| self.focus.as_deref().is_none_or(|focus| profile.accepts_focus(focus)))
    }
}

impl culprit_protocol::source_observation::CollectionSource for super::CollectionDescription {
    type Observation = super::SourceObservation;
    fn observation(&self) -> &Self::Observation {
        &self.observation
    }
    fn source_name(&self) -> &str {
        &self.source
    }
    fn continuity(&self) -> &culprit_model::SourceContinuity {
        &self.continuity
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }

    fn partition_is_consistent(&self) -> bool {
        self.partition_is_consistent()
    }
}

#[cfg(test)]
mod tests {
    use super::{AcquisitionPolicy, NativeDataset};
    use culprit_portable_roster::engine_ids;

    /// The others read their replication by other means, so such a receipt can't be theirs.
    #[test]
    fn only_some_engines_read_replication_through_a_database_connection() {
        let owns = NativeDataset::owns_database_replication;
        assert_eq!([engine_ids::POSTGRES, engine_ids::MYSQL].map(|engine| owns(&engine)), [true; 2]);
        assert_eq!([engine_ids::MSSQL, engine_ids::SQLITE].map(|engine| owns(&engine)), [false; 2]);
    }
}
