//! What the tests ask about the lock counters of two scans, without the rest of a history.
use crate::SnapshotDraft;
use culprit_model::identity::ScanReference;
use culprit_mssql::catalog::index_operations::contention::history::{
    ContentionBaseline, EscalationBaseline, IndexPopulation,
};

pub struct IndexBaselines {
    pub contention: Option<ContentionBaseline>,
    pub escalations: Option<EscalationBaseline>,
    pub unchanged_locks: bool,
    pub unchanged_escalations: bool,
}

impl SnapshotDraft {
    pub fn index_counters(&self) -> IndexPopulation<'_> {
        let reference =
            if self.identity_names_this_database() { self.into() } else { ScanReference::dated(&self.taken_at) };
        IndexPopulation::from_scan(reference, self.indexes.iter().map(|index| (&index.base, index.contention())))
    }

    pub fn index_baselines_from(&self, previous: &Self) -> IndexBaselines {
        let (later, earlier) = (self.index_counters(), previous.index_counters());
        IndexBaselines {
            contention: later.locks_from(&earlier),
            escalations: later.escalations_from(&earlier),
            unchanged_locks: later.locks_since(&earlier).unchanged,
            unchanged_escalations: later.escalations_since(&earlier).unchanged,
        }
    }
}
