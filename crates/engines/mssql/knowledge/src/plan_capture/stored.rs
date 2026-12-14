//! A stored statement must belong to its own kind of native read even when the
//! payload is missing, the parser is disabled, or no optional proof was taken.
use crate::{
    facts::MssqlFact,
    plan_cache::{
        definitions::{
            MssqlCachedDefinition, MssqlCachedPayload, MssqlRetainedPlanDefinition,
            scope::{self, OriginalDefinitions},
        },
        runtime::CachedStatementContext,
    },
};
use culprit_model::{Result, error_detail::DeliveryProblem, plan::DefinitionPayload};
use culprit_protocol::reports::cached_plans::CachedPlanPayload;

#[derive(Clone, Copy)]
pub(super) enum Definition<'a> {
    Cached(&'a MssqlCachedDefinition),
    Retained(&'a MssqlRetainedPlanDefinition),
}

pub struct StoredStatement<'a>(Definition<'a>);

impl<Request, Source, Row, Session> MssqlFact<Request, Source, Row, Session> {
    pub fn stored_statement(&self, source: &impl OriginalDefinitions) -> Result<Option<StoredStatement<'_>>> {
        let definition = match self {
            Self::MssqlCachedDefinition(row) => Definition::Cached(row),
            Self::MssqlRetainedPlan(row) => Definition::Retained(row),
            _ => return Ok(None),
        };
        definition.bind(source).map(Some)
    }
}

impl<'a> Definition<'a> {
    pub(super) fn bind(self, source: &impl OriginalDefinitions) -> Result<StoredStatement<'a>> {
        let (dataset, proofs_match) = match self {
            Self::Cached(row) => (scope::CACHED, scope::cached_plan_proofs_match(row, source)),
            Self::Retained(row) => (scope::RETAINED, scope::retained_plan_proofs_match(row, source)),
        };
        if !proofs_match {
            return Err(DeliveryProblem::Integrity.error());
        }
        scope::require_source(source, dataset)?;
        let valid = match self {
            Self::Cached(row) => row.is_valid(),
            Self::Retained(row) => row.is_valid(),
        };
        if !valid {
            return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }
        Ok(StoredStatement(self))
    }
}

impl<'a> StoredStatement<'a> {
    #[cfg(feature = "plan-codecs")]
    pub(super) fn definition(&self) -> Definition<'a> {
        self.0
    }

    /// Only a retained batch can carry actual execution or input evidence.
    pub(crate) fn retained_definition(&self) -> Result<&'a MssqlRetainedPlanDefinition> {
        match self.0 {
            Definition::Retained(row) => Ok(row),
            Definition::Cached(_) => Err(DeliveryProblem::Integrity.error()),
        }
    }

    pub fn statement(&self) -> (&'a CachedStatementContext, &'a MssqlCachedPayload) {
        match self.0 {
            Definition::Cached(row) => (&row.context, &row.statement),
            Definition::Retained(row) => (&row.context, &row.statement),
        }
    }

    pub fn plan(&self) -> (CachedPlanPayload, &'a DefinitionPayload) {
        match self.0 {
            Definition::Cached(row) => (CachedPlanPayload::EstimatedPlan, &row.estimated_plan.payload),
            Definition::Retained(row) => (CachedPlanPayload::RetainedPlan, &row.batch_plan.payload),
        }
    }
}
