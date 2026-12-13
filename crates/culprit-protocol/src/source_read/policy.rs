//! A question's scheduled position and evidence contract come from the owner of the read.
use super::ReadAuthority;
use culprit_model::i18n::Message;

#[derive(Clone, Copy)]
pub struct ReadPolicy {
    /// Stable observation order on disk. A native preference can change admission order only.
    pub order: usize,
    pub authority: ReadAuthority,
    pub source: Option<&'static str>,
    pub needs_live_episode: bool,
    pub prompt: Option<fn() -> Message>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnapshotRows {
    /// Each row must match the admitted native scope and dataset.
    Restricted,
    Unscoped,
}

#[derive(Clone, Copy)]
pub struct SnapshotQuestion<Dataset> {
    pub policy: ReadPolicy,
    pub dataset: Dataset,
    pub rows: SnapshotRows,
}

impl<Dataset: Copy> SnapshotQuestion<Dataset> {
    /// Binding the native dataset into the installed roster must preserve the read's entire policy.
    pub const fn bind<Bound>(self, dataset: Bound) -> SnapshotQuestion<Bound> {
        SnapshotQuestion { dataset, policy: self.policy, rows: self.rows }
    }
}

#[derive(Clone, Copy)]
pub enum QuestionDefinition<Dataset> {
    Snapshot(SnapshotQuestion<Dataset>),
    Activity(ReadPolicy),
}

impl<Dataset: Copy> QuestionDefinition<Dataset> {
    pub const fn policy(self) -> ReadPolicy {
        match self {
            Self::Snapshot(question) => question.policy,
            Self::Activity(policy) => policy,
        }
    }

    pub const fn dataset(self) -> Option<Dataset> {
        match self {
            Self::Snapshot(question) => Some(question.dataset),
            Self::Activity(_) => None,
        }
    }

    pub const fn collection(self) -> crate::TelemetryCollection<Dataset> {
        match self {
            Self::Snapshot(question) => crate::TelemetryCollection::Snapshot(question.dataset),
            Self::Activity(_) => crate::TelemetryCollection::Activity,
        }
    }
}
