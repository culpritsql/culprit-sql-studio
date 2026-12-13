//! SQL Server source-question declaration and shared worker authority.
use culprit_model::{i18n::Message, message};
pub mod logical;
pub mod query_compilation;
pub mod temporary;
use crate::dataset::MssqlDataset;
use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult, Result, SharedResourceIdentity, SharedResourceKind, locate_error,
    waits::{WaitClass, WaitMechanism},
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const WORKER_QUEUE_SOURCE: &str = crate::read_sources::activity::WORKER_QUEUE.id;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlQuestion {
    CompilationHistory,
    HyperscaleLogComponents,
    TemporarySpaceContributors,
    WorkerStarvation,
    RelationalInputContext,
    CurrentExecutionProfile,
    OutputGrantRetention,
}

pub enum Authority {
    Logical,
    Local,
    LocalOrShared,
}

pub enum QuestionDataset {
    Native(MssqlDataset),
    RetainedPlans,
}

pub struct QuestionDefinition {
    pub order: usize,
    pub authority: Authority,
    pub dataset: QuestionDataset,
    pub source: Option<&'static str>,
    pub needs_live_episode: bool,
    pub prompt: Option<fn() -> Message>,
}

impl MssqlQuestion {
    pub const ALL: &'static [Self] = &[
        Self::CompilationHistory,
        Self::HyperscaleLogComponents,
        Self::TemporarySpaceContributors,
        Self::WorkerStarvation,
        Self::RelationalInputContext,
        Self::CurrentExecutionProfile,
        Self::OutputGrantRetention,
    ];

    pub const fn definition(self) -> QuestionDefinition {
        use self::Authority::{Local, LocalOrShared, Logical};
        use self::QuestionDataset::{Native, RetainedPlans};

        let (order, authority, dataset, source, needs_live_episode, prompt): (_, _, _, _, _, Option<fn() -> Message>) =
            match self {
                Self::CompilationHistory => (0, Logical, Native(MssqlDataset::QueryCompilation), None, false, None),
                Self::HyperscaleLogComponents => {
                    (1, Logical, Native(MssqlDataset::HyperscaleLogComponents), None, false, None)
                }
                Self::TemporarySpaceContributors => (
                    2,
                    Local,
                    Native(MssqlDataset::TaskSpace),
                    None,
                    true,
                    Some(|| message!("view.tempdb_question.question")),
                ),
                Self::WorkerStarvation => (
                    5,
                    LocalOrShared,
                    Native(MssqlDataset::WorkerStarvation),
                    Some(WORKER_QUEUE_SOURCE),
                    true,
                    Some(|| message!("view.worker_starvation.question")),
                ),
                Self::RelationalInputContext => {
                    (6, Local, RetainedPlans, None, false, Some(|| message!("view.relational_input_question.question")))
                }
                Self::CurrentExecutionProfile => (
                    7,
                    Local,
                    Native(MssqlDataset::CurrentExecutionProfile),
                    None,
                    true,
                    Some(|| message!("view.execution_profile.question")),
                ),
                Self::OutputGrantRetention => (8, Local, Native(MssqlDataset::CurrentRequestMemory), None, true, None),
            };
        QuestionDefinition { order, authority, dataset, source, needs_live_episode, prompt }
    }

    pub fn requires_native_row(self) -> bool {
        match self {
            Self::CurrentExecutionProfile | Self::OutputGrantRetention | Self::WorkerStarvation => true,
            Self::CompilationHistory
            | Self::HyperscaleLogComponents
            | Self::TemporarySpaceContributors
            | Self::RelationalInputContext => false,
        }
    }

    pub fn history_reuse(self) -> Option<(Message, [Message; 2])> {
        (self == Self::CurrentExecutionProfile).then(crate::incident_history::reused_execution_profile)
    }

    /// Only these observations nominate a waiting follow-up before a read has been enrolled.
    pub fn from_observed_wait(class: WaitClass, mechanism: Option<WaitMechanism>) -> Option<Self> {
        match (class, mechanism) {
            (WaitClass::Workers, None) => Some(Self::WorkerStarvation),
            (WaitClass::Network, Some(WaitMechanism::ClientResultOutput)) => Some(Self::OutputGrantRetention),
            _ => None,
        }
    }

    /// A transient read may also capture the same inputs as its retained sibling.
    pub fn admit_before(self) -> Option<Self> {
        match self {
            Self::CurrentExecutionProfile => Some(Self::RelationalInputContext),
            _ => None,
        }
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
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        if !shared_worker_context(context) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let CollectionTarget::Shared(target) = &context.target else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        Ok(Self { target: target.clone(), partition: context.partition.clone() })
    }
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && self.target.engine == crate::ID
            && matches!(self.target.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
            && self.partition.is_valid_for(&CollectionTarget::Shared(self.target.clone()))
            && matches!(&self.partition,
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member == &self.target)
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && Self::from_context(context).is_ok_and(|actual| actual == *self)
    }
}

fn shared_worker_context(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && context.database_writable.is_none()
        && matches!((&context.target, &context.partition),
            (CollectionTarget::Shared(owner),SourcePartition::InstanceLocal {member:Some(member),epoch:Some(_)} )
                if owner==member && owner.engine==crate::ID
                    && matches!(owner.kind,SharedResourceKind::Instance|SharedResourceKind::Node))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::fixture;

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
    fn worker_question_and_log_component_question_keep_distinct_native_populations() {
        let worker = MssqlQuestion::WorkerStarvation.definition();
        assert!(matches!(worker.authority, Authority::LocalOrShared));
        assert!(matches!(worker.dataset, QuestionDataset::Native(MssqlDataset::WorkerStarvation)));
        assert_eq!(worker.source, Some(WORKER_QUEUE_SOURCE));
        assert!(worker.needs_live_episode);
        assert!(MssqlQuestion::WorkerStarvation.requires_native_row());

        let components = MssqlQuestion::HyperscaleLogComponents.definition();
        assert!(matches!(components.authority, Authority::Logical));
        assert!(matches!(components.dataset, QuestionDataset::Native(MssqlDataset::HyperscaleLogComponents)));
        assert!(!components.needs_live_episode);
        assert!(!MssqlQuestion::HyperscaleLogComponents.requires_native_row());
    }

    #[test]
    fn observed_queue_and_result_transfer_nominate_only_their_own_live_reads() {
        for (class, mechanism, expected) in [
            (WaitClass::Workers, None, MssqlQuestion::WorkerStarvation),
            (WaitClass::Network, Some(WaitMechanism::ClientResultOutput), MssqlQuestion::OutputGrantRetention),
        ] {
            let question = MssqlQuestion::from_observed_wait(class, mechanism).unwrap();
            assert_eq!(question, expected);
            assert!(question.definition().needs_live_episode);
        }
        assert_eq!(MssqlQuestion::from_observed_wait(WaitClass::Network, None), None);
        assert_eq!(MssqlQuestion::from_observed_wait(WaitClass::Memory, None), None);
    }

    #[test]
    fn only_the_current_profile_has_precedence_over_the_retained_input_read() {
        for &question in MssqlQuestion::ALL {
            assert_eq!(
                question.admit_before(),
                (question == MssqlQuestion::CurrentExecutionProfile).then_some(MssqlQuestion::RelationalInputContext)
            );
        }
    }
}
