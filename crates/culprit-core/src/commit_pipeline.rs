//! The native fact union supplies the concrete observations in the commit pipeline report.

use culprit_check_kit::replication::ReplicationEntry;
use culprit_model::resources::FileIoCounters;
use culprit_mssql::resources::{log_rates::ConfiguredLogRateLimits, space::OperationalSpace};
use culprit_protocol::reports::commit_pipeline::{CommitPipelineCounter, CommitPipelineOriginal};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(test)]
export_bindings!(CommitPipelineFact);

pub type CommitPipelineReport = culprit_protocol::reports::commit_pipeline::CommitPipelineReport<CommitPipelineFact>;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CommitPipelineFact {
    Counters { original: CommitPipelineOriginal, values: Vec<CommitPipelineCounter> },
    FileIo { original: CommitPipelineOriginal, point: Box<FileIoCounters> },
    Allocation { original: CommitPipelineOriginal, point: Box<OperationalSpace> },
    Replica { original: CommitPipelineOriginal, entry: Box<ReplicationEntry> },
    ConfiguredRates { original: CommitPipelineOriginal, point: Box<ConfiguredLogRateLimits> },
    Engine { original: CommitPipelineOriginal, fact: crate::facts::EngineFact },
}
impl CommitPipelineFact {
    pub(crate) fn describe(
        &self,
    ) -> (&CommitPipelineOriginal, culprit_checks::views::commit_pipeline::FactSummary<'_>) {
        use culprit_checks::views::commit_pipeline::FactSummary;
        match self {
            Self::Counters { original, values } => (original, FactSummary::Counters(values)),
            Self::FileIo { original, .. } => (original, FactSummary::FileIo),
            Self::Allocation { original, .. } => (original, FactSummary::Allocation),
            Self::Replica { original, entry } => (original, FactSummary::Replica(&entry.explanation)),
            Self::ConfiguredRates { original, .. } => (original, FactSummary::ConfiguredRates),
            Self::Engine { original, fact } => (original, FactSummary::Engine(fact.commit_context_summary())),
        }
    }
}

#[cfg(test)]
mod tests;
