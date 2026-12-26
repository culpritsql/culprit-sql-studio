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
use culprit_model::{Result, error::ErrorDetail, error_detail::DeliveryProblem, plan::DefinitionPayload};
use culprit_mssql_portable::{
    plan::{CODEC_SHOWPLAN_XML, MssqlPlan, MssqlPlanFacts},
    reports::statements::CachedStatementIdentity,
};
use culprit_protocol::{
    own_cached_statements::{CachedStatement, OwnCachedStatements},
    reports::cached_plans::CachedPlanPayload,
};

#[derive(Clone, Copy)]
pub(super) enum Definition<'a> {
    Cached(&'a MssqlCachedDefinition),
    Retained(&'a MssqlRetainedPlanDefinition),
}

pub struct StoredStatement<'a>(Definition<'a>);

impl<Request, Source: OriginalDefinitions, Row> OwnCachedStatements<Source> for MssqlFact<Request, Source, Row> {
    type Statement<'a>
        = StoredStatement<'a>
    where
        Self: 'a;

    fn cached_statement(&self, source: &Source) -> Result<Option<StoredStatement<'_>>> {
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

impl CachedStatement for StoredStatement<'_> {
    type Identity = CachedStatementIdentity;
    type PlanFacts = MssqlPlanFacts;

    const CODEC: &'static str = CODEC_SHOWPLAN_XML.tag;

    fn identity(&self) -> CachedStatementIdentity {
        self.statement().0.identity.clone()
    }

    fn text(&self) -> &DefinitionPayload {
        &self.statement().1.payload
    }

    fn plan(&self) -> (CachedPlanPayload, &DefinitionPayload) {
        match self.0 {
            Definition::Cached(row) => (CachedPlanPayload::EstimatedPlan, &row.estimated_plan.payload),
            Definition::Retained(row) => (CachedPlanPayload::RetainedPlan, &row.batch_plan.payload),
        }
    }

    /// Contradictory original proofs invalidate the read, even if the XML was parsed.
    fn parsed_plan(&self) -> Result<Option<MssqlPlan>> {
        match self.parse() {
            Ok(plan) => Ok(Some(plan)),
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)) => Err(error),
            Err(_) => Ok(None),
        }
    }
}

impl<'a> StoredStatement<'a> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        plan_cache::definitions::MssqlRelationalInputProof,
        plan_capture::tests::cached_definitions::{HASH, cached, document, statement},
    };

    #[test]
    fn a_plan_that_nobody_can_read_is_missing_and_a_read_that_contradicts_itself_is_refused() {
        let readable = cached(&document(&statement(HASH, 1, false)));
        let kept = StoredStatement(Definition::Cached(&readable));
        assert!(kept.parsed_plan().unwrap().is_some());
        assert_eq!(kept.identity(), readable.context.identity);
        assert_eq!(kept.text(), &readable.statement.payload);
        assert_eq!(kept.plan(), (CachedPlanPayload::EstimatedPlan, &readable.estimated_plan.payload));

        let another = cached(&document(&statement("0xFEDCBA9876543210", 1, false)));
        assert!(StoredStatement(Definition::Cached(&another)).parsed_plan().unwrap().is_none());

        let proof = MssqlRelationalInputProof {
            source_scope: String::new(),
            input_sha256: Default::default(),
            bindings: vec![],
        };
        let contradicted = MssqlCachedDefinition { relational_input_proof: Some(proof), ..readable.clone() };
        let refused = StoredStatement(Definition::Cached(&contradicted)).parsed_plan().unwrap_err();
        assert_eq!(refused.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}
