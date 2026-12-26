//! Bind the protocol's native admission rules to the installed capture types.
use crate::retained_synthesis::collected_evidence::{captures_of, every_engine};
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
        // The place of the capture is judged with its target, once both are known.
        snapshot.is_valid() && every_engine().any(|engine| engine.reads_one_member(snapshot.dataset))
    }
    fn accepts_local_read(dataset: SnapshotDataset, execution: &NativeReadContext) -> bool {
        captures_of(&execution.target.engine()).names_member(dataset, &execution.target, &execution.partition)
    }
    fn owns_database_replication(engine: &EngineId) -> bool {
        <dyn crate::NativeReplication>::for_engine(engine).known_property().is_some()
    }
    fn servers_have_role(engine: &EngineId) -> bool {
        let statements = crate::engines::native_spec_for_id(engine).statements();
        statements.report().is_none_or(|report| report.has_role())
    }
    fn settings_partition<'a>(
        execution: &'a NativeReadContext,
        settings: &NativeSettingsContext,
    ) -> Option<&'a SourcePartition> {
        let engine = execution.target.engine();
        let owner = crate::engines::native_spec_for_id(&engine).settings()?;
        settings.is_valid_for(engine).then(|| owner.partition(settings.format, execution))?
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

    #[test]
    fn only_the_servers_of_a_cluster_that_writes_everywhere_have_no_role() {
        let has_role = NativeDataset::servers_have_role;
        let engines = [engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::MSSQL, engine_ids::YUGABYTE];
        assert_eq!(engines.map(|engine| has_role(&engine)), [true, true, true, false]);
    }
}
