//! SQL Server source-question declaration and shared worker authority.
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DatasetFields,
    own_datasets::OwnQuestions,
    own_followups::{CauseQuestions, FollowupCause},
    source_read::{
        QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SharedReadAuthority, SnapshotQuestion, SnapshotRows,
    },
};
mod answers;
pub mod current_work;
pub mod execution_profile;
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
use crate::{dataset::MssqlDataset, facts::MssqlFact};
use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult, Result, SharedResourceIdentity, SharedResourceKind, locate_error,
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

pub const fn definition(question: MssqlQuestion) -> SnapshotQuestion<DatasetFields<MssqlDataset>> {
    match question {
        MssqlQuestion::CompilationHistory => SnapshotQuestion {
            dataset: DatasetFields::Native(MssqlDataset::QueryCompilation),
            rows: SnapshotRows::Unscoped,
            policy: ReadPolicy {
                order: 0,
                authority: ReadAuthority::Local,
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
                authority: ReadAuthority::LocalOrShared,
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
                authority: ReadAuthority::Local,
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
                authority: ReadAuthority::Local,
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
                authority: ReadAuthority::Local,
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
                authority: ReadAuthority::Local,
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
        FollowupCause::FailedRuns { .. } => CauseQuestions::Asks(&[MssqlQuestion::CompilationHistory]),
        // The general question about a lock names everybody who takes part.
        FollowupCause::LockWait(_) => CauseQuestions::NoQuestion,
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

/// Shared worker resources have no database updateability role. Their exact native member/process must
/// match the original shared observation; neither a database name nor a local route establishes this owner.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct SharedResourceReadScope {
    pub target: SharedResourceIdentity,
    pub partition: SourcePartition,
}
impl SharedResourceReadScope {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }
}

impl SharedReadAuthority for SharedResourceReadScope {
    fn accepts_target(target: &SharedResourceIdentity) -> bool {
        target.engine == crate::ID
            && matches!(target.kind, SharedResourceKind::Instance | SharedResourceKind::Node | SharedResourceKind::Pool)
    }

    fn from_context(context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Shared(target) = &context.target else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        let scope = Self { target: target.clone(), partition: context.partition.clone() };
        // A server has no role. A pool's poll names the one of the database that it was read in, and that says nothing
        // about the pool.
        let has_role = context.database_writable.is_some() && target.kind != SharedResourceKind::Pool;
        if !context.has_qualified_local_owner() || has_role || !scope.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(scope)
    }

    fn is_valid(&self) -> bool {
        self.target.is_valid()
            && Self::accepts_target(&self.target)
            && self.partition.is_valid_for(&CollectionTarget::Shared(self.target.clone()))
            && matches!(&self.partition,
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member == &self.target)
    }

    fn target(&self) -> &SharedResourceIdentity {
        &self.target
    }

    fn partition(&self) -> &SourcePartition {
        &self.partition
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::fixture;
    use culprit_model::{ActivityKey, NativeActivityIdentity};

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
    fn only_the_original_shared_worker_member_and_epoch_match() {
        let (mut original, _) = fixture::local();
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &original.partition else {
            panic!("native member");
        };
        original.target = CollectionTarget::Shared(member.clone());
        original.database_writable = None;
        let scope = SharedResourceReadScope::from_context(&original).unwrap();
        assert!(scope.matches_context(&original));

        let mut restarted = original.clone();
        let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else {
            panic!("native process");
        };
        *epoch = Some("new-process".into());
        assert!(SharedResourceReadScope::from_context(&restarted).is_ok());
        assert!(!scope.matches_context(&restarted));

        original.database_writable = Some(true);
        assert!(SharedResourceReadScope::from_context(&original).is_err());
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
        assert!(asked.matches_context(&read(None)));
        assert!(asked.matches_context(&read(Some(false))), "another database of the same pool");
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
        assert!(matches!(worker.policy.authority, ReadAuthority::LocalOrShared));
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
    fn a_client_that_takes_no_result_is_explained_by_a_question_which_needs_the_live_request() {
        let session = NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T10:00:00.003".into() };
        let key = ActivityKey { session, request: None, transaction: None };
        let cause = FollowupCause::ClientOutput { key: &key, statement: None };
        let question = questions_about(&cause).first().unwrap();
        assert_eq!(question, MssqlQuestion::OutputGrantRetention);
        assert!(definition(question).policy.needs_live_episode);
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
