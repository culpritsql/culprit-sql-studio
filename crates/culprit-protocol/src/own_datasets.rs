//! What an engine says about the datasets and the questions that only it has.
//!
//! The host's unions of them, with one variant for each engine, come from the generated list. An engine answers for its
//! facts and not for the names of its datasets, because those are declared with its portable records.

use crate::{
    CollectionSubject, DatasetFields, RetainedPointFamily, StateSnapshotDescription, TelemetryStream,
    own_rows::FactOwner, source_observation::CollectionSource, source_read::QuestionDefinition,
};
use culprit_model::{Result, i18n::Message};

/// What a capture recorded about its read, for an engine that judges the place of the read.
pub struct ReadHeader<'a, Dataset> {
    /// `None` for a read that isn't a completed snapshot.
    pub snapshot: Option<&'a StateSnapshotDescription<DatasetFields<Dataset>>>,
    /// Whether the read recorded nothing else about itself: no request, no question and no scope.
    pub is_bare: bool,
}

pub trait OwnDatasets: FactOwner {
    fn streams(dataset: Self::Dataset) -> &'static [TelemetryStream];

    /// Whether a plain read of the dataset may be about this subject.
    fn validate_plain_subject(dataset: Self::Dataset, subject: &CollectionSubject) -> Result<()>;

    /// Whether it can be read without a request, a question or a scope.
    fn permits_plain_capture(dataset: Self::Dataset) -> bool;

    /// Which history its points belong to. `None` if nobody reads them over time.
    fn retained_point_family(dataset: Self::Dataset) -> Option<RetainedPointFamily>;

    /// Whether one of its captures can be the original of an incident.
    fn admits_incident_original(dataset: Self::Dataset) -> bool;

    /// Whether the place that a read without a scope recorded fits the dataset. `None` leaves it to the shared rules.
    fn place_fits<Host: From<Self::Dataset> + PartialEq>(
        dataset: Self::Dataset,
        source: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool>;
}

pub trait OwnQuestions: FactOwner {
    /// Every question that this engine asks about an open incident.
    const QUESTIONS: &'static [Self::Question];

    /// What the question reads, and under which policy.
    fn definition(question: Self::Question) -> QuestionDefinition<DatasetFields<Self::Dataset>>;

    /// The question to admit first, because this one's read answers it too.
    fn admit_before(question: Self::Question) -> Option<Self::Question>;

    /// What a report says when an earlier answer to the question was used again: a label and two details.
    fn history_reuse(question: Self::Question) -> Option<(Message, [Message; 2])>;
}
