use crate::finding::Finding;
use crate::model::SnapshotDraft as Snapshot;
use culprit_model::finding::CheckInfo;
use culprit_model::{
    check_evidence::CheckEvidence,
    engine_access::{CheckEngines, CheckPlans, EngineAccess},
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;

/// A check is a pure function from a snapshot to findings. It never touches a live connection.
pub trait Check: Send + Sync {
    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo;
    fn run_in(&self, snapshot: &Snapshot, engine: EngineAccess, plans: CheckPlans<'_>) -> Vec<Finding>;
    /// Who or what can be responsible for the problem that it finds, and what a reader is told as long as nobody is known.
    fn responsible(&self) -> Responsibility;
    /// The extension's version, when its author records one. It never inherits Culprit's own package version.
    fn version(&self) -> Option<&str> {
        None
    }
    /// Embedders can declare positive evidence too. Existing plugins still run, without claiming a negative result.
    fn evidence_in(&self, _snapshot: &Snapshot, _engine: EngineAccess) -> CheckEvidence {
        CheckEvidence::Insufficient(culprit_model::message!("evidence.undeclared").into())
    }
}
