//! A question's scheduled position and evidence contract come from the owner of the read.
use super::ReadAuthority;
use culprit_model::i18n::Message;

/// How a recipe selects its input and which names its response must preserve.
/// A collection can have one fixed source without a source-specific recipe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadSource {
    Collection,
    Fixed(&'static str),
    Selected(&'static str),
}

impl ReadSource {
    pub const fn selector(self) -> Option<&'static str> {
        match self {
            Self::Selected(source) => Some(source),
            Self::Fixed(_) | Self::Collection => None,
        }
    }

    /// Empty and provisional responses must name the same sources as populated ones.
    pub(crate) fn accepts<'a>(self, mut names: impl Iterator<Item = &'a str>) -> bool {
        match self {
            Self::Collection => true,
            Self::Fixed(expected) | Self::Selected(expected) => {
                names.next() == Some(expected) && names.next().is_none()
            }
        }
    }
}

/// What the answer has to have in common with the report that it explains. It decides whether a server that hides its start
/// can answer, because nobody knows then whether it was started again in between.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SameAs {
    /// The run of the server. Its tasks, memory and counters begin again with the next one.
    Run,
    /// The request. No other run has its session again, with the same number and the same time of login.
    Request,
    /// The database. It keeps these rows when its server is started again.
    Database,
}

#[derive(Clone, Copy)]
pub struct ReadPolicy {
    /// Stable observation order on disk. A native preference can change admission order only.
    pub order: usize,
    pub authority: ReadAuthority,
    pub needs_same: SameAs,
    pub source: ReadSource,
    pub needs_live_episode: bool,
    pub prompt: Option<fn() -> Message>,
    /// What stays unknown when the login lacks the right that the read declares, and what is known all the same. For a
    /// source that needs more than the other reads of the database.
    pub missing_right: Option<fn() -> Message>,
    /// What nobody knows because its answer can't be used. The argument is a sentence that says why.
    pub without_answer: fn(Message) -> Message,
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
    /// Validate the name before freezing even a zero-row result.
    pub fn single_source(
        self,
        context: &crate::NativeReadContext,
        coverage: culprit_model::StateSourceCoverage,
    ) -> culprit_model::Result<crate::StateSnapshotDescription<Dataset>> {
        if !self.policy.source.accepts(std::iter::once(coverage.source.as_str())) {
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

    /// The same question, with the dataset in its host's union.
    pub fn map_dataset<Bound>(self, place: impl FnOnce(Dataset) -> Bound) -> QuestionDefinition<Bound> {
        match self {
            Self::Snapshot(question) => QuestionDefinition::Snapshot(question.bind(place(question.dataset))),
            Self::Activity(policy) => QuestionDefinition::Activity(policy),
        }
    }

    pub const fn collection(self) -> crate::TelemetryCollection<Dataset> {
        match self {
            Self::Snapshot(question) => crate::TelemetryCollection::Snapshot(question.dataset),
            Self::Activity(_) => crate::TelemetryCollection::Activity,
        }
    }
}
