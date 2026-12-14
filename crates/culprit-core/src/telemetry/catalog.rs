//! Versioned native catalog facts are definitions, independent of counters and rendered messages.
#[cfg(test)]
export_bindings!(ObjectDefinitionFact);

use super::{CollectionDescription, Deserialize, Result, Serialize, SnapshotDataset, TS, invalid_page, require_rule};
use culprit_model::{error_detail::CollectionStop, locate_error};
#[cfg(test)]
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::query_definitions::{NativeRetainedPlan, QueryDefinition, VersionedDefinition};
pub type ObjectDefinitionRecord = culprit_protocol::query_definitions::ObjectDefinitionRecord<ObjectDefinitionFact>;
mod mssql;
pub(in crate::telemetry) use super::primitives::valid_local_time as local_time;

use culprit_model::catalog::{CatalogEvidence, NativeCatalogDefinition};

impl super::TelemetryRecord {
    /// Preserve the source's choice of a versioned definition or a measured catalog population.
    pub fn from_catalog(source: &str, evidence: CatalogEvidence) -> Result<Self> {
        match evidence {
            CatalogEvidence::Definition(catalog) => Ok(Self::ObjectDefinition(ObjectDefinitionRecord::new(
                source.into(),
                ObjectDefinitionFact::NativeCatalog(catalog),
            )?)),
            CatalogEvidence::Counters(point) if point.is_valid() => Ok(Self::Operational(crate::Observation::sample(
                source,
                point.catalog.key()?,
                crate::ObservationBody::CatalogCounters(point),
            ))),
            CatalogEvidence::Counters(_) => Err(CollectionStop::InvalidPage.error()),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum ObjectDefinitionFact {
    Statement(Box<QueryDefinition>),
    RetainedPlan(Box<NativeRetainedPlan>),
    NativeCatalog(Box<NativeCatalogDefinition>),
    Engine(crate::facts::EngineFact),
}

/// Only a native statement can authorize statement-specific interpretation.
/// Companion rows still have to authenticate their own namespace.
pub(crate) enum BoundPlan<'a> {
    Statement(culprit_mssql::plan_capture::StoredStatement<'a>),
    Retained(&'a NativeRetainedPlan),
    Unsupported,
}

impl VersionedDefinition for ObjectDefinitionFact {
    fn key(&self) -> Result<String> {
        match self {
            Self::NativeCatalog(catalog) => catalog.key(),
            Self::RetainedPlan(plan) => Ok(plan.definition.id.clone()),
            Self::Statement(statement) => culprit_protocol::capture_digest(&statement.identity),
            Self::Engine(fact) => fact.definition_key(),
        }
    }
    fn is_valid(&self) -> bool {
        match self {
            Self::NativeCatalog(catalog) => catalog.is_valid(),
            Self::RetainedPlan(plan) => plan.is_valid(),
            Self::Statement(statement) => statement.is_valid(),
            Self::Engine(fact) => fact.is_valid_definition(),
        }
    }
    fn redact(&mut self, profile: &culprit_model::Profile) -> Result<()> {
        let grammar = profile.grammar();
        match self {
            Self::NativeCatalog(catalog) => catalog.redact(grammar),
            Self::RetainedPlan(retained) => {
                let plan = &mut retained.definition.plan;
                if let culprit_model::plan::DefinitionPayload::Available { text, .. } = plan {
                    *plan = super::plan_for_profile(text, profile);
                }
            }
            Self::Statement(statement) => {
                statement.sql.redact_for_grammar(grammar);
            }
            Self::Engine(fact) => fact.redact_definition(grammar)?,
        }
        Ok(())
    }
}

impl<'a> BoundPlan<'a> {
    /// Live pages and reopened snapshots authenticate the same source, catalog family and plan.
    pub(crate) fn bind(definition: &'a ObjectDefinitionRecord, source: &CollectionDescription) -> Result<Self> {
        require_rule(
            source
                .observation
                .accepts_snapshot_record(culprit_protocol::TelemetryStream::ObjectDefinitions, &definition.source),
            || locate_error!(invalid_page(), "telemetry.export.object_stream_and_source_match"),
        )?;
        match &definition.fact {
            ObjectDefinitionFact::Statement(statement) => {
                require_rule(statement.matches_source(source)?, || {
                    locate_error!(invalid_page(), "telemetry.export.object_statement_matches_source")
                })?;
                Ok(BoundPlan::Unsupported)
            }
            ObjectDefinitionFact::RetainedPlan(plan) => {
                require_rule(source.observation.snapshot_dataset() == Some(SnapshotDataset::RetainedPlans), || {
                    locate_error!(invalid_page(), "telemetry.export.retained_plan_dataset_matches")
                })?;
                plan.definition.require_source(source)?;
                Ok(BoundPlan::Retained(plan))
            }
            ObjectDefinitionFact::Engine(fact) => {
                let statement = definition
                    .fact
                    .stored_mssql_statement(source)
                    .map(|statement| statement.map_or(BoundPlan::Unsupported, BoundPlan::Statement))
                    .map_err(|_| locate_error!(invalid_page(), "telemetry.export.object_native_plan_proofs_match"))?;
                fact.require_catalog_dataset(source.observation.snapshot_dataset())?;
                Ok(statement)
            }
            ObjectDefinitionFact::NativeCatalog(_) => Ok(BoundPlan::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MssqlObjectIdentity;
    use culprit_model::catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES};
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};

    #[test]
    fn catalog_expressions_keep_native_versions_and_bound_bodies() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
        let first =
            CatalogExpression::sql_for_grammar("(N'first-secret')", mssql_grammar, MAX_CATALOG_EXPRESSION_BYTES);
        let second =
            CatalogExpression::sql_for_grammar("(N'second-secret')", mssql_grammar, MAX_CATALOG_EXPRESSION_BYTES);
        assert!(first.is_valid() && second.is_valid());
        assert_eq!(first.payload, second.payload);
        assert_ne!(first.native_sha256, second.native_sha256);
        assert!(!serde_json::to_string(&first).unwrap().contains("first-secret"));
        let oversized = CatalogExpression::sql_for_grammar(
            &"x".repeat(MAX_CATALOG_EXPRESSION_BYTES + 1),
            mssql_grammar,
            MAX_CATALOG_EXPRESSION_BYTES,
        );
        assert!(oversized.is_valid());
        assert!(matches!(oversized.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }));
    }
    #[test]
    fn redaction_growth_cannot_exceed_the_requested_or_absolute_body_limit() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        for limit in [MAX_CATALOG_EXPRESSION_BYTES, 1024] {
            let raw = "''+".repeat((limit - 2) / 3) + "''";
            assert!(raw.len() <= limit);
            let expression = CatalogExpression::sql_for_grammar(
                &raw,
                crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
                limit,
            );
            assert!(expression.is_valid());
            assert!(matches!(
                expression.payload,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
            ));
        }
    }
    #[test]
    fn object_identity_preserves_generation_without_accepting_a_fabricated_offset() {
        let first = MssqlObjectIdentity {
            database_id: 5,
            object_id: 100,
            created_without_offset: "2026-11-10T07:00:00.123".into(),
        };
        assert!(first.is_valid());
        let mut recreated = first.clone();
        recreated.created_without_offset = "2026-11-10T07:01:00.123".into();
        assert_ne!(first.key().unwrap(), recreated.key().unwrap());
        recreated.created_without_offset.push('Z');
        assert!(!recreated.is_valid());
    }
}
