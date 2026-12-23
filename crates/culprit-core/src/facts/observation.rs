//! Select the native proof carried by a recorded scope. Shared framing lives in Protocol.
use super::{
    EngineFact, ask,
    clickhouse::CaptureEnvelope,
    mssql::{MssqlCaptureFact, MssqlHostFact},
    mysql::MysqlRecords,
    postgres::PostgresRecords,
};
use crate::telemetry::{ActivityBlockingFocusResult, SnapshotDataset, SourceReadQuestion};
use culprit_mssql::resources::history::scope::ScopedHistory;
use culprit_protocol::SampleHistoryHeader;
use culprit_protocol::source_observation::{ActivityScope, ReadScope, SampleScope, SnapshotProof};

impl ReadScope for EngineFact {
    type Question = SourceReadQuestion;
    fn for_question(question: SourceReadQuestion, owner: culprit_model::EngineId) -> Option<Self> {
        question.snapshot_scope(owner)
    }
    fn question_for(&self, owner: culprit_model::EngineId) -> Option<crate::telemetry::SourceReadQuestion> {
        if self.engine() != owner {
            return None;
        }
        ask!(questions, self, |fact| fact.captured_question(), None)
    }
}
impl SampleScope for EngineFact {
    type Proof<'a> = ScopedHistory<'a>;
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<ScopedHistory<'_>> {
        ask!(investigations, self, |fact| fact.scoped_history(header), None)
    }
}
impl ActivityScope<ActivityBlockingFocusResult> for EngineFact {
    type Row = crate::telemetry::ActivityObservation;

    fn accepts_activity_row(&self, row: &Self::Row) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.accepts_row(row))
    }
    fn is_valid_activity_source_read_header(&self, snapshot: &culprit_protocol::ActivitySnapshotDescription) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.is_valid_header(snapshot))
    }
    fn accepts_activity_source(
        &self,
        source: &impl culprit_protocol::activity::ActivityFocusSource,
        snapshot: &culprit_protocol::ActivitySnapshotDescription,
    ) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.is_valid_source(source, snapshot))
    }
    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &culprit_protocol::ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool {
        matches!(self, Self::Postgres(fact) if fact.is_valid_focused_blocking_scope(snapshot, result))
    }
}
impl SnapshotProof<SnapshotDataset> for EngineFact {
    type Row = crate::telemetry::ActivityObservation;
    type Source = crate::telemetry::CollectionDescription;

    fn scope_database_writable(&self) -> Option<bool> {
        ask!(questions, self, |fact| fact.scope_database_writable(), None)
    }

    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        ask!(investigations, self, |fact| fact.investigation_database_writable(is_shared_target), None)
    }

    fn matches_selection_scope(
        &self,
        source: &Self::Source,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        subject: &culprit_protocol::CollectionSubject,
        input: Option<&crate::telemetry::SnapshotInput>,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_selection_scope(source, snapshot, subject, input),
            Self::Postgres(fact) => input.is_none() && fact.matches_selection_scope(source, snapshot),
            Self::Mysql(fact) => input.is_none() && fact.matches_selection_scope(source, snapshot),
            Self::Clickhouse(fact) => {
                let Some(crate::telemetry::SnapshotInput::Target(target)) = input else {
                    return false;
                };
                let Self::Clickhouse(selected) = target.as_ref() else { return false };
                fact.matches_selection_scope(source, snapshot, selected)
            }
            _ => false,
        }
    }

    fn snapshot_collection(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
    ) -> crate::telemetry::TelemetryCollection {
        match self {
            Self::Mssql(fact) => {
                crate::telemetry::TelemetryCollection::Snapshot(fact.snapshot_dataset().unwrap_or(snapshot.dataset))
            }
            Self::Postgres(fact) => fact.snapshot_collection(snapshot),
            Self::Mysql(fact) => fact.snapshot_collection(snapshot),
            Self::Clickhouse(fact) => fact.snapshot_collection(snapshot),
            _ => crate::telemetry::TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }
    fn scope_focus_key(&self) -> culprit_model::error::Result<Option<String>> {
        match self {
            Self::Mssql(fact) => fact.scope_focus_key(),
            Self::Clickhouse(fact) => fact.scope_focus_key(),
            _ => Ok(None),
        }
    }
    fn snapshot_scope_covers_request(&self, snapshot: &crate::telemetry::StateSnapshotDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Postgres(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Mysql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Clickhouse(fact) => fact.snapshot_scope_covers_request(snapshot),
            _ => false,
        }
    }
}
