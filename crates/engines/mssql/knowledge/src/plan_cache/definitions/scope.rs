//! The native definition owner admits its own cache and retained statement
//! sources. Proofs require an identified member. A plan without proof can
//! still be decoded when the source has no original member authority.
use super::{
    MssqlCachedDefinition, MssqlParameterContextProof, MssqlRelationalInputBinding, MssqlRelationalInputProof,
    MssqlRetainedPlanDefinition, invalid, parameter_context::MSSQL_PARAMETER_CONTEXT_SCOPE_DOMAIN as PARAMETER_SCOPE,
    relational_input::MSSQL_RELATIONAL_INPUT_SCOPE_DOMAIN as INPUT_SCOPE,
};
use crate::{
    facts::MssqlFact,
    plan_capture::cache::{CacheRead, CacheSource},
    source_read,
};
use culprit_model::{ObservationBounds, Result, locate_error, plan::facts::PlanParameterContext};
use culprit_mssql_portable::{capture::MssqlQuestion, plan::MssqlCurrentTypeSchema};
use culprit_protocol::{
    NativeReadContext, SourcePartition, own_followups::AnswersQuestion, query_definitions::DefinitionSource,
    source_observation::ReadSays, source_read::SourceReadExecutionScope,
};

pub(crate) const CACHED: CacheRead = CacheRead::Definitions;
pub(crate) const RETAINED: CacheRead = CacheRead::RetainedPlans;

/// The host's capture, as the rules about a statement with its plan take it.
pub trait OriginalDefinitions: CacheSource + DefinitionSource + AnswersQuestion<MssqlQuestion> {}

impl<Source: CacheSource + DefinitionSource + AnswersQuestion<MssqlQuestion>> OriginalDefinitions for Source {}

/// A capture that was admitted as the read of all statements, or of those that a question named.
struct DefinitionCapture<'a, Source> {
    source: &'a Source,
    observed_from: &'a str,
    /// An open page has no end clock yet. The same proof is checked again after EOF.
    observed_until: Option<&'a str>,
    /// Where the read ran, if it answered a question.
    execution: Option<&'a NativeReadContext>,
}

impl<'a, Source: OriginalDefinitions> DefinitionCapture<'a, Source> {
    fn admit(source: &'a Source, expected: CacheRead) -> Option<Self> {
        let read = source.state_read()?;
        let (target, partition) = source.target_partition();
        let execution = match read.says {
            ReadSays::Nothing => None,
            ReadSays::Question(execution) => {
                let question = expected.asked_as()?;
                let names_its_server = match read.observed_until {
                    Some(_) => execution.can_be_asked(true, read.hidden_start),
                    None => execution.has_local_owner(),
                };
                let answered = source.was_asked(question)
                    && source.partition_is_consistent()
                    && partition == &SourcePartition::Target
                    && execution.target == *target
                    && names_its_server
                    && SourceReadExecutionScope::under(source_read::definition(question).policy, execution).is_ok();
                Some(answered.then_some(execution)?)
            }
            ReadSays::DatabaseRole | ReadSays::More => return None,
        };
        let admitted = expected.reads(read.dataset)
            && target.engine() == crate::ID
            && (execution.is_some() || target.database().is_some())
            && partition.is_valid_for(target);
        admitted.then_some(Self {
            source,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            execution,
        })
    }

    fn proof_scope(&self, domain: &'static str) -> Result<String> {
        let (_, partition) = self.source.target_partition();
        let partition = self.execution.map_or(partition, |execution| &execution.partition);
        let is_known = partition.is_qualified() || self.execution.is_some_and(NativeReadContext::has_local_owner);
        if !matches!(partition, SourcePartition::InstanceLocal { .. }) || !is_known {
            return Err(locate_error!(invalid()));
        }
        self.source.scoped_definition(domain, &())
    }

    fn covers_schema(&self, schema: &MssqlCurrentTypeSchema) -> bool {
        schema.is_valid()
            && match self.observed_until {
                Some(until) => ObservationBounds::new(self.observed_from, until)
                    .is_some_and(|bounds| bounds.contains(&schema.observed_at)),
                None => ObservationBounds::new(self.observed_from, &schema.observed_at).is_some(),
            }
    }
}

pub(crate) fn require_source(source: &impl OriginalDefinitions, expected: CacheRead) -> Result<()> {
    DefinitionCapture::admit(source, expected)
        .map(|_| ())
        .ok_or_else(|| culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")))
}

fn proof_scope(source: &impl OriginalDefinitions, expected: CacheRead, domain: &'static str) -> Result<String> {
    DefinitionCapture::admit(source, expected).ok_or_else(|| locate_error!(invalid()))?.proof_scope(domain)
}

pub fn source_supports_relational_inputs(source: &impl OriginalDefinitions) -> bool {
    [CACHED, RETAINED].into_iter().any(|expected| proof_scope(source, expected, INPUT_SCOPE).is_ok())
}

pub fn source_supports_parameter_context(source: &impl OriginalDefinitions) -> bool {
    proof_scope(source, RETAINED, PARAMETER_SCOPE).is_ok()
}

pub fn bind_cached_relational_inputs(
    source: &impl OriginalDefinitions,
    definition: &MssqlCachedDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    MssqlRelationalInputProof::for_cached_scope(proof_scope(source, CACHED, INPUT_SCOPE)?, definition, bindings)
}

pub fn bind_retained_relational_inputs(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    MssqlRelationalInputProof::for_retained_scope(proof_scope(source, RETAINED, INPUT_SCOPE)?, definition, bindings)
}

pub fn bind_retained_parameter_context(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    context: PlanParameterContext,
) -> Result<MssqlParameterContextProof> {
    MssqlParameterContextProof::for_scope(proof_scope(source, RETAINED, PARAMETER_SCOPE)?, definition, context)
}

/// A native reader may not have had member authority. Preserve the plan
/// without scalar evidence in that case, and propagate any invalid content.
pub(crate) fn original_parameter_context(
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
    context: PlanParameterContext,
) -> Result<Option<MssqlParameterContextProof>> {
    let Ok(scope) = proof_scope(source, RETAINED, PARAMETER_SCOPE) else { return Ok(None) };
    MssqlParameterContextProof::for_scope(scope, definition, context).map(Some)
}

pub fn cached_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlCachedDefinition,
) -> bool {
    proof_scope(source, CACHED, INPUT_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_cached_contents(definition)
}

pub fn retained_relational_inputs_match(
    proof: &MssqlRelationalInputProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    proof_scope(source, RETAINED, INPUT_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_retained_contents(definition)
}

pub fn parameter_context_matches_source(
    proof: &MssqlParameterContextProof,
    source: &impl OriginalDefinitions,
    definition: &MssqlRetainedPlanDefinition,
) -> bool {
    proof_scope(source, RETAINED, PARAMETER_SCOPE).is_ok_and(|scope| scope == proof.source_scope)
        && proof.matches_contents(definition)
}

/// The kept plan of a request, if its proofs belong to the read that brought it.
pub fn retained_plan<'a, Request, Source, Row>(
    fact: &'a MssqlFact<Request, Source, Row>,
    source: &impl OriginalDefinitions,
) -> Option<&'a MssqlRetainedPlanDefinition> {
    let MssqlFact::MssqlRetainedPlan(definition) = fact else { return None };
    retained_plan_proofs_match(definition, source).then_some(definition)
}

pub fn cached_plan_proofs_match(value: &MssqlCachedDefinition, source: &impl OriginalDefinitions) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| cached_relational_inputs_match(proof, source, value))
        && current_schema_matches_source(source, value.current_type_schema.as_ref(), CACHED)
}

pub fn retained_plan_proofs_match(value: &MssqlRetainedPlanDefinition, source: &impl OriginalDefinitions) -> bool {
    value.relational_input_proof.as_ref().is_none_or(|proof| retained_relational_inputs_match(proof, source, value))
        && value
            .parameter_context_proof
            .as_ref()
            .is_none_or(|proof| parameter_context_matches_source(proof, source, value))
        && current_schema_matches_source(source, value.current_type_schema.as_ref(), RETAINED)
}

fn current_schema_matches_source(
    source: &impl OriginalDefinitions,
    schema: Option<&MssqlCurrentTypeSchema>,
    expected: CacheRead,
) -> bool {
    schema.is_none_or(|schema| {
        DefinitionCapture::admit(source, expected)
            .is_some_and(|capture| capture.covers_schema(schema) && capture.proof_scope(INPUT_SCOPE).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{authority::fixture, dataset::MssqlDataset, test_support::page_waits::holder_of_a_server};
    use culprit_model::{SourceContinuity, SourceState};
    use culprit_protocol::{
        CollectionTarget, DatasetFields, StateSnapshotDescription,
        captured_snapshot::HeaderSource,
        source_observation::{CollectionSource, StateRead},
    };

    /// The texts and plans of single statements, or of the whole cache.
    struct Statements {
        read: NativeReadContext,
        answers_a_question: bool,
    }

    impl CollectionSource for Statements {
        type Observation = ();
        fn observation(&self) -> &() {
            &()
        }
        fn source_name(&self) -> &str {
            CACHED.source()
        }
        fn continuity(&self) -> &SourceContinuity {
            &SourceContinuity::Unverified
        }
        fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
            let partition = if self.answers_a_question { &SourcePartition::Target } else { &self.read.partition };
            (&self.read.target, partition)
        }
        fn partition_is_consistent(&self) -> bool {
            true
        }
    }

    impl HeaderSource for Statements {
        type NativeDataset = MssqlDataset;
        fn operational_header(&self) -> Option<&StateSnapshotDescription<DatasetFields<MssqlDataset>>> {
            None
        }
        fn state_read(&self) -> Option<StateRead<'_, DatasetFields<MssqlDataset>>> {
            static DATASET: DatasetFields<MssqlDataset> = CACHED.dataset();
            Some(StateRead {
                dataset: &DATASET,
                observed_from: &self.read.observed_from,
                observed_until: Some(&self.read.observed_until),
                hidden_start: None,
                says: if self.answers_a_question { ReadSays::Question(&self.read) } else { ReadSays::Nothing },
            })
        }
        fn operational_context(&self) -> Result<NativeReadContext> {
            Ok(self.read.clone())
        }
        fn execution_context(&self) -> Option<&NativeReadContext> {
            self.answers_a_question.then_some(&self.read)
        }
    }

    impl DefinitionSource for Statements {
        fn scoped_definition(&self, domain: &'static str, _: &impl serde::Serialize) -> Result<String> {
            Ok(domain.into())
        }
    }

    impl AnswersQuestion<MssqlQuestion> for Statements {
        fn answered_read(&self, _: MssqlQuestion) -> Option<(&NativeReadContext, SourceState)> {
            None
        }
        fn was_asked(&self, question: MssqlQuestion) -> bool {
            self.answers_a_question && question == MssqlQuestion::StatementDefinitions
        }
    }

    /// The cache of a server has the statements of every database. Nobody reads all of them for a whole server.
    #[test]
    fn statements_of_a_whole_server_come_only_as_an_answer_from_a_known_run_of_it() {
        let admitted = |read: &NativeReadContext, answers_a_question| {
            require_source(&Statements { read: read.clone(), answers_a_question }, CACHED).is_ok()
        };
        let (database, server) = (fixture::local().0, holder_of_a_server().1);
        assert!(admitted(&database, false) && admitted(&database, true));
        assert!(!admitted(&server, false) && admitted(&server, true));
        for mut unknown in [database, server] {
            let SourcePartition::InstanceLocal { epoch, .. } = &mut unknown.partition else { unreachable!() };
            *epoch = None;
            assert!(!admitted(&unknown, true), "{:?}", unknown.target);
        }
    }

    /// A proof stands beside a saved plan, and the next server can have another plan under the same number. So a cache whose
    /// server didn't name itself proves nothing.
    #[test]
    fn only_the_cache_of_a_known_server_proves_whose_plan_it_is() {
        let known = fixture::local().0;
        let SourcePartition::InstanceLocal { member, .. } = known.partition.clone() else { unreachable!() };
        let nameless = SourcePartition::InstanceLocal { member: None, epoch: None };
        let without_a_start = SourcePartition::InstanceLocal { member, epoch: None };
        for (partition, answers_a_question, proves) in [
            (known.partition.clone(), false, true),
            (known.partition.clone(), true, true),
            (SourcePartition::Target, false, false),
            (nameless, false, false),
            (without_a_start, false, false),
        ] {
            let read = NativeReadContext { partition, ..known.clone() };
            let source = Statements { read, answers_a_question };
            assert!(require_source(&source, CACHED).is_ok(), "{:?}", source.read.partition);
            assert_eq!(source_supports_relational_inputs(&source), proves, "{:?}", source.read.partition);
        }
    }
}
