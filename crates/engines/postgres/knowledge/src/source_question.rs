//! A native question declares a finite read, separately from any host receipt authorizing it.
use crate::facts::PostgresFact;
use culprit_model::{Result, i18n::Message, message};
use culprit_protocol::{
    CollectionSubject, DatasetFields, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, OwnQuestions, ReadHeader},
    source_observation::CollectionSource,
    source_read::{QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotRows},
};

mod answers;
mod followups;
mod prerequisite;
mod scopes;

pub use answers::PostgresAnswer;
pub use prerequisite::PostgresPrerequisite;

pub use culprit_postgres_portable::capture::PostgresQuestion;

pub use culprit_postgres_portable::capture::PostgresDataset;

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnDatasets
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    fn streams(dataset: PostgresDataset) -> &'static [TelemetryStream] {
        match dataset {
            PostgresDataset::TransactionMetadata | PostgresDataset::SubscriptionWriters => {
                &[TelemetryStream::OperationalSamples]
            }
        }
    }

    fn validate_plain_subject(_: PostgresDataset, _: &CollectionSubject) -> Result<()> {
        Ok(())
    }

    fn permits_plain_capture(_: PostgresDataset) -> bool {
        true
    }

    fn retained_point_family(dataset: PostgresDataset) -> Option<RetainedPointFamily> {
        match dataset {
            PostgresDataset::TransactionMetadata => Some(RetainedPointFamily::TransactionMetadata),
            PostgresDataset::SubscriptionWriters => None,
        }
    }

    fn repeats_every(_: PostgresDataset) -> Option<u32> {
        None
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
    match question {
        PostgresQuestion::TransactionMetadata => SnapshotQuestion {
            dataset: PostgresDataset::TransactionMetadata,
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 3,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Run,
                source: ReadSource::Fixed(crate::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| message!("view.transaction_metadata.title")),
                missing_right: None,
                without_answer: |why| message!("view.transaction_metadata.without_answer", why = why),
            },
        },
        PostgresQuestion::SubscriptionWriters => SnapshotQuestion {
            dataset: PostgresDataset::SubscriptionWriters,
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 13,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Run,
                source: ReadSource::Fixed(crate::subscription_writers::SUBSCRIPTION_WRITERS_SOURCE),
                // The worker starts again and again, and the row in its way is still there after the errors.
                needs_live_episode: false,
                prompt: Some(|| message!("incident.pg_subscription.writers.title")),
                missing_right: Some(|| message!("incident.pg_subscription.writers.missing_right")),
                without_answer: |why| message!("incident.pg_subscription.writers.without_answer", why = why),
            },
        },
    }
}
