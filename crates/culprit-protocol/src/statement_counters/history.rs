//! Whose counters a read has.
use crate::{DiagnosticInputIneligibility, QueryIdGeneration, SourcePartition};
use culprit_model::derived_diagnosis::CollectedQueryPopulation;

/// The read of an engine that has what each statement did since the read before, so that its hours can be ranked.
pub struct CountedSource {
    pub name: &'static str,
    /// Whose counters a read of this partition has. Refused if the read can't say which server it was, because then
    /// nobody can add up two of them.
    pub history: fn(&SourcePartition) -> Result<CountedHistory, DiagnosticInputIneligibility>,
}

/// Two reads with the same answer count the same statements under the same IDs. A restart of the server doesn't change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedHistory {
    /// The server that counts, because each one has only its own work.
    pub population: CollectedQueryPopulation,
    pub query_ids: QueryIdGeneration,
}
