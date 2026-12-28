//! A statement that a server still had together with its plan, whichever engine it belongs to.
use crate::{
    CachedPlanEntry, CachedPlanIdentity,
    facts::{EngineFact, ask},
    telemetry::{CollectionDescription, ObjectDefinitionRecord},
};
use culprit_checks::plan_presentation::cached;
use culprit_model::{EngineId, Result};
use culprit_plans::PlanReadError;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, lift_plan};
use culprit_protocol::own_cached_statements::CachedStatement;
#[cfg(engine_answers = "cached_statements")]
use culprit_protocol::own_cached_statements::OwnCachedStatements as _;

pub(crate) type Presentation<'a> = cached::Presentation<'a, AnyNativePlan, ExtendedEventsBatch>;

pub(crate) trait BoundStatement {
    fn explain(
        &self,
        definition: &ObjectDefinitionRecord,
        view: &Presentation<'_>,
        engine: &EngineId,
    ) -> Result<CachedPlanEntry>;
}

impl<Own: CachedStatement> BoundStatement for Own
where
    CachedPlanIdentity: From<Own::Identity>,
    AnyNativePlan: From<Own::PlanFacts>,
{
    fn explain(
        &self,
        definition: &ObjectDefinitionRecord,
        view: &Presentation<'_>,
        engine: &EngineId,
    ) -> Result<CachedPlanEntry> {
        view.statement(definition, CachedPlanIdentity::from(self.identity()), self.text(), self.plan(), || {
            view.scope
                .require_codec(engine, Own::CODEC)
                .map_err(|refusal| PlanReadError::from(refusal).into_error())?;
            self.parsed_plan()?.map(lift_plan).transpose()
        })
    }
}

impl EngineFact {
    /// `None` if it isn't such a statement. An error if its proofs don't fit the read.
    pub(crate) fn cached_statement(
        &self,
        _source: &CollectionDescription,
    ) -> Result<Option<Box<dyn BoundStatement + '_>>> {
        ask!(
            cached_statements,
            self,
            |fact| Ok(fact
                .cached_statement(_source)?
                .map(|statement| Box::new(statement) as Box<dyn BoundStatement + '_>)),
            Ok(None)
        )
    }
}
