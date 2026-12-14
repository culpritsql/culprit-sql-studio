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
        culprit_mysql_knowledge::replication::owns_database_replication(engine)
            || culprit_postgres_knowledge::replication::owns_database_replication(engine)
    }
    fn settings_partition<'a>(
        execution: &'a NativeReadContext,
        settings: &NativeSettingsContext,
    ) -> Option<&'a SourcePartition> {
        let engine = execution.target.engine();
        let local = culprit_mssql::read_sources::settings_acquisition_uses_execution_partition(&engine);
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
