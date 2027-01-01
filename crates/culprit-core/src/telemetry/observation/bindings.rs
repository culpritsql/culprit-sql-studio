//! Bind the protocol's native admission rules to the installed capture types.
use crate::retained_synthesis::collected_evidence::{captures_of, every_engine};
use crate::telemetry::{
    ActivityObservation, ActivityRequestFocus, NativeDataset, NativeSettingsContext, RequestFocusPolicy,
    SnapshotDataset, StateSnapshotDescription,
};
use culprit_check_kit::own_settings::OwnSettings;
use culprit_model::EngineId;
use culprit_protocol::{
    CollectionSubject, CollectionTarget, NativeDatasetRules as _, NativeReadContext, SourcePartition,
    source_observation::{AcquisitionPolicy, FollowedRequests},
};

impl AcquisitionPolicy<NativeSettingsContext> for NativeDataset {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription) -> bool {
        // The place of the capture is judged with its target, once both are known.
        snapshot.is_valid() && every_engine().any(|engine| engine.reads_one_member(snapshot.dataset))
    }
    fn accepts_local_read(dataset: SnapshotDataset, execution: &NativeReadContext) -> bool {
        captures_of(&execution.target.engine()).names_member(dataset, &execution.target, &execution.partition)
    }
    fn lists_a_database(&self) -> bool {
        self.permits_plain_capture() && self.validate_plain_subject(&CollectionSubject::Database).is_ok()
    }
    fn owns_database_replication(engine: &EngineId) -> bool {
        crate::engines::replication::policy(engine).is_some_and(|own| own.known_property.is_some())
    }
    fn servers_have_role(engine: &EngineId) -> bool {
        crate::engines::statement_report(engine).is_none_or(|report| report.has_role())
    }
    fn settings_partition<'a>(
        execution: &'a NativeReadContext,
        settings: &NativeSettingsContext,
    ) -> Option<&'a SourcePartition> {
        settings.is_valid_for(execution.target.engine()).then(|| settings.format.partition(execution))?
    }
}

impl FollowedRequests<ActivityObservation> for NativeDataset {
    fn follows(request: &ActivityRequestFocus) -> bool {
        request.is_current_request_work_focus()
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
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset;
    use culprit_portable_roster::engine_ids;
    use culprit_postgres_knowledge::reads::PostgresQuestion;

    /// The others read their replication by other means, so such a receipt can't be theirs.
    #[test]
    fn only_some_engines_read_replication_through_a_database_connection() {
        let owns = NativeDataset::owns_database_replication;
        assert_eq!([engine_ids::POSTGRES, engine_ids::MYSQL].map(|engine| owns(&engine)), [true; 2]);
        assert_eq!([engine_ids::MSSQL, engine_ids::SQLITE].map(|engine| owns(&engine)), [false; 2]);
    }

    #[test]
    fn a_question_or_the_state_of_a_server_is_no_list_of_a_database() {
        let lists = |dataset: MysqlCaptureDataset| NativeDataset::Mysql(dataset).lists_a_database();
        assert!(lists(MysqlCaptureDataset::SessionMemory));
        assert!(!lists(MysqlCaptureDataset::ReplicaWriters), "it's asked about one incident");
        assert!(!lists(MysqlCaptureDataset::ThreadPool), "it's about the server");
        for question in PostgresQuestion::ALL {
            assert!(!NativeDataset::Postgres(question.dataset()).lists_a_database(), "{question:?}");
        }
    }

    #[test]
    fn only_the_servers_of_a_cluster_that_writes_everywhere_have_no_role() {
        let has_role = NativeDataset::servers_have_role;
        let engines = [engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::MSSQL, engine_ids::YUGABYTE];
        assert_eq!(engines.map(|engine| has_role(&engine)), [true, true, true, false]);
    }
}
