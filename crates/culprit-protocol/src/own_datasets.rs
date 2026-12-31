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

    /// How many seconds pass until a collector reads it again by itself. `None` leaves the time to the collector.
    fn repeats_every(dataset: Self::Dataset) -> Option<u32>;

    /// Whether one of its captures can be the original of an incident.
    fn admits_incident_original(dataset: Self::Dataset) -> bool;

    /// Whether one of its captures names statements that another capture, of the ones that spilled, has only by ID.
    fn names_spilled_statements(dataset: Self::Dataset) -> bool;

    /// Whether one of its captures holds statements together with their plans.
    fn holds_cached_statements(dataset: Self::Dataset) -> bool;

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

/// A question as an engine knows it: one of its own, or the one that several engines answer, each in its own way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskedQuestion<Own> {
    SecondaryRecovery,
    Own(Own),
}

/// How an engine writes into a capture which question it answers.
pub trait OwnQuestionScopes: OwnQuestions {
    /// The fact that names the question, and nothing else. `None` if the engine isn't asked, or if its read writes down
    /// more than that.
    fn scope(question: AskedQuestion<Self::Question>) -> Option<Self>;

    /// The question that such a fact names.
    fn asked(&self) -> Option<AskedQuestion<Self::Question>>;

    /// Whether the server may end the request before a question in second place is asked.
    fn is_urgent(question: AskedQuestion<Self::Question>) -> bool;
}

/// How an engine checks and explains an incident row from a dataset of its own.
pub trait OwnIncidentDatasets<Row: crate::own_rows::HostRow>: FactOwner {
    type Report;
    type ReportKind: Copy;

    /// Validate that `point` is a well-formed incident row of `dataset`.
    fn validate_incident_row(dataset: Self::Dataset, point: Option<&Row>) -> Result<()>;

    /// Explain `point` using the saved report of one of this engine's report kinds. `opened` is the row that opened the
    /// incident, if `point` is a later one and somebody can still read the first.
    fn explain_incident_row(
        dataset: Self::Dataset,
        point: Option<&Row>,
        opened: Option<&Row>,
        receipt: &crate::DiagnosticEvidenceRef,
        explain_report: impl FnOnce(Self::ReportKind) -> Result<Self::Report>,
    ) -> Result<crate::derived_diagnosis::explanation::IncidentExplanation>;
}
