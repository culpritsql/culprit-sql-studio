//! SQL Server source-question declaration and shared worker authority.
use culprit_model::{
    SharedResourceKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DatasetFields,
    own_datasets::OwnQuestions,
    own_followups::{CauseQuestions, FollowupCause},
    recipes::Trigger,
    source_read::{
        QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotRows,
        SourceReadExecutionScope,
    },
};
mod answers;
pub mod current_work;
pub mod execution_profile;
mod explanations;
mod followups;
pub mod log_rate;
pub mod logical;
pub mod named_statement;
mod operational;
pub mod output_grant;
pub mod prerequisite;
pub mod query_compilation;
pub mod recent_compilations;
pub mod relational_input;
mod scopes;
pub mod statement_definitions;
pub mod temporary;
pub mod workers;
use crate::{
    dataset::MssqlDataset,
    facts::MssqlFact,
    questions::{COMPILATIONS, QUESTIONS},
    request_work::workers::WORKER_SCOPES,
};
use culprit_protocol::NativeReadContext;

pub use prerequisite::{CurrentExecutionPrerequisite, MssqlPrerequisite};

culprit_protocol::about_one_request!(
    log_rate::LogRateAnswer,
    output_grant::OutputGrantRetentionAnswer,
    query_compilation::QueryCompilationAnswer,
    recent_compilations::RecentCompilationsAnswer,
    relational_input::RelationalInputAnswer,
    statement_definitions::StatementDefinitionsAnswer,
    temporary::TemporaryResourceAnswer,
    workers::WorkerStarvationAnswer,
);

pub const WORKER_QUEUE_SOURCE: &str = crate::read_sources::activity::WORKER_QUEUE.id;

pub use answers::MssqlAnswer;
pub use culprit_mssql_portable::capture::MssqlQuestion;

/// The poll that found an incident doesn't always know the role of its database. After a failover the same server and
/// process can still be there, so an answer has to say that it may be about the other role.
fn unknown_role(original: &NativeReadContext, answer: &NativeReadContext) -> Option<Message> {
    let writable = answer.database_writable.filter(|_| original.database_writable.is_none())?;
    Some(message!(
        "incident.unanswered.mssql.role_before",
        writable = MessageValue::keyword(if writable { "yes" } else { "no" })
    ))
}

/// Whether an answer comes from the server and the role of its original. If that server hides its start, the answer had to show
/// when it came in that it can do without.
pub(crate) fn is_from_the_server_of(
    question: MssqlQuestion,
    answer: &NativeReadContext,
    original: &NativeReadContext,
) -> bool {
    SourceReadExecutionScope::under(definition(question).policy, answer)
        .is_ok_and(|scope| scope.matches_original_context(original))
}

/// Where the question may be asked: in a database, and also on a whole server if a request can be found there as well.
pub(crate) const fn authority(question: MssqlQuestion) -> ReadAuthority {
    definition(question).policy.authority
}

pub(crate) const DATABASE_OR_SERVER: ReadAuthority = ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]);

pub const fn definition(question: MssqlQuestion) -> SnapshotQuestion<DatasetFields<MssqlDataset>> {
    match question {
        MssqlQuestion::CompilationHistory => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::QueryCompilation),
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 0,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Database,
                source: ReadSource::Collection,
                needs_live_episode: false,
                prompt: None,
                missing_right: None,
                without_answer: |why| message!("view.compilation.without_answer", why = why),
            },
        },
        MssqlQuestion::HyperscaleLogComponents => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::HyperscaleLogComponents),
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 1,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Run,
                source: ReadSource::Collection,
                needs_live_episode: false,
                prompt: None,
                missing_right: None,
                without_answer: |why| message!("view.hyperscale_log_components.without_answer", why = why),
            },
        },
        MssqlQuestion::TemporarySpaceContributors => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::TaskSpace),
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 2,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Run,
                source: ReadSource::Collection,
                needs_live_episode: true,
                prompt: Some(|| message!("view.tempdb_question.question")),
                missing_right: Some(|| message!("view.tempdb_question.missing_right")),
                without_answer: |why| message!("view.tempdb_question.without_answer", why = why),
            },
        },
        MssqlQuestion::WorkerStarvation => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::WorkerStarvation),
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 5,
                authority: ReadAuthority::LocalOrShared(WORKER_SCOPES),
                needs_same: SameAs::Run,
                source: ReadSource::Selected(WORKER_QUEUE_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| message!("view.worker_starvation.question")),
                missing_right: Some(|| message!("view.worker_starvation.missing_right")),
                without_answer: |why| message!("view.worker_starvation.without_answer", why = why),
            },
        },
        MssqlQuestion::RelationalInputContext => SnapshotQuestion {
            dataset: DatasetFields::RetainedPlans,
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 6,
                authority: DATABASE_OR_SERVER,
                needs_same: SameAs::Run,
                source: ReadSource::Collection,
                needs_live_episode: false,
                prompt: Some(|| message!("view.relational_input_question.question")),
                missing_right: Some(|| message!("view.relational_input_question.missing_right")),
                without_answer: |why| message!("view.relational_input_question.without_answer", why = why),
            },
        },
        MssqlQuestion::CurrentExecutionProfile => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::CurrentExecutionProfile),
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 7,
                authority: DATABASE_OR_SERVER,
                needs_same: SameAs::Request,
                source: ReadSource::Fixed(crate::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| message!("view.execution_profile.question")),
                missing_right: Some(|| message!("view.execution_profile.missing_right")),
                without_answer: |why| message!("view.execution_profile.without_answer", why = why),
            },
        },
        MssqlQuestion::OutputGrantRetention => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::CurrentRequestMemory),
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 8,
                authority: DATABASE_OR_SERVER,
                needs_same: SameAs::Request,
                source: ReadSource::Collection,
                needs_live_episode: true,
                prompt: None,
                missing_right: None,
                without_answer: |why| message!("view.output_grant_retention.without_answer", why = why),
            },
        },
        MssqlQuestion::StatementDefinitions => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::CachedDefinitions),
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 10,
                authority: DATABASE_OR_SERVER,
                needs_same: SameAs::Run,
                source: ReadSource::Selected(statement_definitions::STATEMENT_DEFINITIONS_SOURCE),
                // The cache keeps a statement longer than its session.
                needs_live_episode: false,
                prompt: None,
                missing_right: Some(|| message!("view.statement_definitions_question.missing_right")),
                without_answer: |why| message!("view.statement_definitions_question.without_answer", why = why),
            },
        },
    }
}

/// What SQL Server can ask about a trouble that every engine can have.
fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<MssqlQuestion> {
    match cause {
        FollowupCause::ClientOutput { .. } => CauseQuestions::Asks(&[MssqlQuestion::OutputGrantRetention]),
        FollowupCause::CurrentWork(_) => {
            CauseQuestions::Asks(&[MssqlQuestion::CurrentExecutionProfile, MssqlQuestion::RelationalInputContext])
        }
        FollowupCause::StatementHour { trigger, .. }
            if QUESTIONS.of(Trigger::Shared(*trigger)).includes(COMPILATIONS) =>
        {
            CauseQuestions::Asks(&[MssqlQuestion::CompilationHistory])
        }
        // The plan of a request that is over can still be in the cache.
        FollowupCause::UnseenWork(_) => CauseQuestions::Asks(&[MssqlQuestion::StatementDefinitions]),
        // The general question about a lock names everybody who takes part.
        FollowupCause::LockWait(_) | FollowupCause::StatementHour { .. } => CauseQuestions::NoQuestion,
    }
}

impl<Request, Source, Row> OwnQuestions for MssqlFact<Request, Source, Row> {
    const QUESTIONS: &'static [MssqlQuestion] = MssqlQuestion::ALL;

    fn definition(question: MssqlQuestion) -> QuestionDefinition<DatasetFields<MssqlDataset>> {
        QuestionDefinition::Snapshot(definition(question))
    }

    /// A transient read may also capture the same inputs as its retained sibling.
    fn admit_before(question: MssqlQuestion) -> Option<MssqlQuestion> {
        (question == MssqlQuestion::CurrentExecutionProfile).then_some(MssqlQuestion::RelationalInputContext)
    }

    fn history_reuse(question: MssqlQuestion) -> Option<(Message, [Message; 2])> {
        (question == MssqlQuestion::CurrentExecutionProfile).then(crate::incident_history::reused_execution_profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::fixture;
    use culprit_model::{ActivityKey, NativeActivityIdentity};
    use culprit_protocol::{CollectionTarget, SharedResourceReadScope};

    type Facts = MssqlFact<(), (), ()>;

    #[test]
    fn only_a_reused_execution_profile_speaks_of_a_reused_profile() {
        let speaks = |question: &&MssqlQuestion| Facts::history_reuse(**question).is_some();
        assert_eq!(
            MssqlQuestion::ALL.iter().filter(speaks).collect::<Vec<_>>(),
            [&MssqlQuestion::CurrentExecutionProfile]
        );
    }

    #[test]
    fn the_role_of_the_database_that_a_pool_was_read_in_says_nothing_about_the_pool() {
        const AT: &str = "2020-01-01T12:00:00Z";
        let pool = crate::resources::pool::fixture::of_process(AT, AT, Some("start"));
        let read = |database_writable| NativeReadContext {
            target: CollectionTarget::Shared(pool.before.pool.clone()),
            partition: pool.partition(),
            observed_from: AT.into(),
            observed_until: AT.into(),
            database_writable,
        };
        // The poll names the role. The answer doesn't.
        let asked = SharedResourceReadScope::from_context(&read(Some(true))).unwrap();
        assert!(asked.is_place_of(&read(None)));
        assert!(asked.is_place_of(&read(Some(false))), "another database of the same pool");
    }

    /// What was asked without the role of the original is also accepted without it, and says so.
    #[test]
    fn an_answer_to_a_poll_that_didnt_know_the_role_says_what_isnt_known() {
        use crate::{read_sources::query_store::QUERY_COMPILATION, test_support::database_followup::receipts};
        use culprit_model::{SourceState::Partial, error::Result};
        use culprit_protocol::{LocalResourceReadScope, source_read::SnapshotReceipts};
        type Words = fn(SnapshotReceipts) -> Result<Vec<Message>>;
        let compiles: Words = |read| {
            let answer = recent_compilations::RecentCompilationsAnswer::from_compilations(read, [])?;
            Ok(answer.incident_history_words().collect())
        };
        let log_rate: Words = |read| {
            let answer = log_rate::LogRateAnswer::from_components(read, [])?;
            Ok(answer.incident_history_words().collect())
        };
        let sources = [QUERY_COMPILATION.id, crate::read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id];
        for (source, answered) in sources.into_iter().zip([compiles, log_rate]) {
            for (role, asked, said) in
                [(None, true, Some(true)), (Some(true), true, Some(false)), (Some(false), false, None)]
            {
                let mut read = receipts(source, Partial);
                read.basis_context.database_writable = role;
                let now = LocalResourceReadScope::from_context(&read.result_context).unwrap();
                assert_eq!(now.matches_original_context(&read.basis_context), asked, "{source} {role:?}");
                let words = answered(read).ok();
                let is_named =
                    |words: Vec<Message>| words.iter().any(|word| word.render().contains("didn't record this"));
                assert_eq!(words.map(is_named), said, "{source} {role:?}");
            }
        }
    }

    /// The collector asks only what the incident's kind declares, and the incident then says that there is no such read.
    #[test]
    fn what_a_trouble_asks_is_declared_for_its_kind() {
        use crate::capture_recipes::{CaptureRead, DECLARED, Selects};
        use culprit_protocol::{NativeRecordIdentity, QueryIdGeneration::InTarget, recipes::SharedTrigger};
        let session = NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T07:00:00.1533333".into() };
        let key = ActivityKey { session, request: None, transaction: None };
        let observation = crate::test_support::page_waits::reference(NativeRecordIdentity::Activity(key.clone()), 0);
        let query = culprit_model::NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
        let statement = culprit_model::NativeIdentity::new("statement");
        let of_an_hour =
            |trigger| (trigger, FollowupCause::StatementHour { trigger, query: &query, query_ids: InTarget });
        let causes = [
            (SharedTrigger::LockWait, FollowupCause::LockWait(&key)),
            (SharedTrigger::ClientWait, FollowupCause::ClientOutput { key: &key, statement: Some(&statement) }),
            (SharedTrigger::LongRequest, FollowupCause::UnseenWork(&key)),
            (SharedTrigger::LongRequest, FollowupCause::CurrentWork(&observation)),
            of_an_hour(SharedTrigger::HeavyStatement),
            of_an_hour(SharedTrigger::FailingStatement),
        ];
        let mut asked = Vec::new();
        for (trigger, cause) in causes {
            let CauseQuestions::Asks(questions) = questions_about(&cause) else { continue };
            for question in questions {
                // A question without a read of its own takes the one of its dataset.
                let with = |selects| DECLARED.iter().find(|read: &&CaptureRead| read.selects == selects);
                let read = with(Selects::Question(*question))
                    .or_else(|| with(Selects::Dataset(definition(*question).dataset)))
                    .unwrap_or_else(|| panic!("nothing answers {question:?}"));
                assert!(
                    QUESTIONS.of(Trigger::Shared(trigger)).includes(read.id),
                    "{trigger:?} doesn't declare {}",
                    read.id
                );
                asked.push(*question);
            }
        }
        assert_eq!(asked.len(), 5, "{asked:?}");
    }

    #[test]
    fn empty_worker_coverage_still_requires_the_registered_worker_queue() {
        let (context, _) = fixture::local();
        let worker = definition(MssqlQuestion::WorkerStarvation);
        let empty = |source: &str| culprit_model::StateSourceCoverage::observed(source.into(), 0, false);
        let snapshot = worker.single_source(&context, empty(WORKER_QUEUE_SOURCE)).unwrap();
        assert_eq!(snapshot.records, 0);
        assert!(matches!(snapshot.dataset, DatasetFields::Native(MssqlDataset::WorkerStarvation)));
        assert!(worker.single_source(&context, empty(crate::read_sources::activity::TASK_SPACE.id)).is_err());
    }

    #[test]
    fn worker_question_and_log_component_question_keep_distinct_native_populations() {
        let worker = definition(MssqlQuestion::WorkerStarvation);
        assert_eq!(worker.policy.authority, ReadAuthority::LocalOrShared(WORKER_SCOPES));
        assert!(matches!(worker.dataset, DatasetFields::Native(MssqlDataset::WorkerStarvation)));
        assert_eq!(worker.policy.source, ReadSource::Selected(WORKER_QUEUE_SOURCE));
        assert!(worker.policy.needs_live_episode);
        assert_eq!(worker.rows, SnapshotRows::Restricted);

        let components = definition(MssqlQuestion::HyperscaleLogComponents);
        assert!(matches!(components.policy.authority, ReadAuthority::Local));
        assert!(matches!(components.dataset, DatasetFields::Native(MssqlDataset::HyperscaleLogComponents)));
        assert!(!components.policy.needs_live_episode);
        assert_eq!(components.rows, SnapshotRows::Unscoped);
    }

    #[test]
    fn the_memory_of_a_client_that_takes_no_result_is_asked_about_only_while_the_request_lives() {
        let session = NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T10:00:00.003".into() };
        let key = ActivityKey { session, request: None, transaction: None };
        let cause = FollowupCause::ClientOutput { key: &key, statement: None };
        assert_eq!(questions_about(&cause), CauseQuestions::Asks(&[MssqlQuestion::OutputGrantRetention]));
        assert!(definition(MssqlQuestion::OutputGrantRetention).policy.needs_live_episode);
        assert_eq!(questions_about(&FollowupCause::LockWait(&key)), CauseQuestions::NoQuestion);
    }

    #[test]
    fn only_the_current_profile_has_precedence_over_the_retained_input_read() {
        for &question in MssqlQuestion::ALL {
            assert_eq!(
                Facts::admit_before(question),
                (question == MssqlQuestion::CurrentExecutionProfile).then_some(MssqlQuestion::RelationalInputContext)
            );
        }
    }
}
