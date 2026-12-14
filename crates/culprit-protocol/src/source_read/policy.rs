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

impl ReadPolicy {
    /// A named read is bound to exactly one source, even if its owner returned no rows.
    /// A general collection can have several sources. Its header still proves their valid shape.
    pub(crate) fn accepts_sources<'a>(self, mut names: impl Iterator<Item = &'a str>) -> bool {
        self.source.is_none_or(|selected| names.next() == Some(selected) && names.next().is_none())
    }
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
    /// A named selector is part of the proof even if the bounded read returned no records.
    pub fn single_source(
        self,
        context: &crate::NativeReadContext,
        coverage: culprit_model::StateSourceCoverage,
    ) -> culprit_model::Result<crate::StateSnapshotDescription<Dataset>> {
        if !self.policy.accepts_sources(std::iter::once(coverage.source.as_str())) {
            return Err(crate::invalid_page());
        }
        crate::StateSnapshotDescription::single_source(self.dataset, context, coverage)
    }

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
