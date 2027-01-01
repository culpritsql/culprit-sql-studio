//! A native question declares a finite read, separately from any host receipt authorizing it.
use crate::{facts::PostgresFact, reads::Read};
use culprit_model::{Result, i18n::Message};
use culprit_protocol::{
    CollectionSubject, DatasetFields, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, OwnQuestions, ReadHeader},
    source_observation::CollectionSource,
    source_read::{QuestionDefinition, SnapshotQuestion, SnapshotRows},
};

mod answers;
mod followups;
mod prerequisite;
mod scopes;

pub use answers::PostgresAnswer;
pub use prerequisite::PostgresPrerequisite;

pub use crate::reads::{PostgresDataset, PostgresQuestion};

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnDatasets
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    fn streams(_: PostgresDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    fn validate_plain_subject(_: PostgresDataset, _: &CollectionSubject) -> Result<()> {
        Ok(())
    }

    fn permits_plain_capture(dataset: PostgresDataset) -> bool {
        matches!(dataset.read(), Read::Page(_))
    }

    fn retained_point_family(dataset: PostgresDataset) -> Option<RetainedPointFamily> {
        dataset.history()
    }

    fn repeats_every(dataset: PostgresDataset) -> Option<u32> {
        dataset.read().declared().repeats.seconds()
    }

    fn admits_incident_original(_: PostgresDataset) -> bool {
        false
    }

    fn names_spilled_statements(_: PostgresDataset) -> bool {
        false
    }

    fn holds_cached_statements(_: PostgresDataset) -> bool {
        false
    }

    fn place_fits<Host: From<PostgresDataset> + PartialEq>(
        _: PostgresDataset,
        _: &impl CollectionSource,
        _: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        None
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnQuestions
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    const QUESTIONS: &'static [PostgresQuestion] = PostgresQuestion::ALL;

    fn definition(question: PostgresQuestion) -> QuestionDefinition<DatasetFields<PostgresDataset>> {
        let declared = definition(question);
        QuestionDefinition::Snapshot(declared.bind(DatasetFields::Native(declared.dataset)))
    }

    fn admit_before(_: PostgresQuestion) -> Option<PostgresQuestion> {
        None
    }

    fn history_reuse(_: PostgresQuestion) -> Option<(Message, [Message; 2])> {
        None
    }
}

pub const fn definition(question: PostgresQuestion) -> SnapshotQuestion<PostgresDataset> {
    SnapshotQuestion { dataset: question.dataset(), rows: SnapshotRows::Restricted, policy: question.policy() }
}
