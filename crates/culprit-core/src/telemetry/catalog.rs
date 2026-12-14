//! Versioned native catalog facts are definitions, independent of counters and rendered messages.
#[cfg(test)]
export_bindings!(ObjectDefinitionFact, ObjectDefinitionRecord,);

use super::{CollectionDescription, Deserialize, Result, Serialize, SnapshotDataset, TS, invalid_page, require_rule};
use crate::telemetry::valid_key;
use culprit_model::{error_detail::CollectionStop, locate_error, valid_digest};
#[cfg(test)]
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::query_definitions::{NativeRetainedPlan, QueryDefinition};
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

impl ObjectDefinitionFact {
    pub(crate) fn bind_plan(&self, source: &CollectionDescription) -> Result<BoundPlan<'_>> {
        match self {
            Self::Statement(statement) => {
                require_rule(statement.matches_source(source)?, || {
                    locate_error!(invalid_page(), "telemetry.export.object_statement_matches_source")
                })?;
                Ok(BoundPlan::Unsupported)
            }
            Self::RetainedPlan(plan) => {
                require_rule(source.observation.snapshot_dataset() == Some(SnapshotDataset::RetainedPlans), || {
                    locate_error!(invalid_page(), "telemetry.export.retained_plan_dataset_matches")
                })?;
                plan.definition.require_source(source)?;
                Ok(BoundPlan::Retained(plan))
            }
            Self::Engine(_) => self
                .stored_mssql_statement(source)
                .map(|statement| statement.map_or(BoundPlan::Unsupported, BoundPlan::Statement))
                .map_err(|_| locate_error!(invalid_page(), "telemetry.export.object_native_plan_proofs_match")),
            Self::NativeCatalog(_) => Ok(BoundPlan::Unsupported),
        }
    }

    pub fn key(&self) -> Result<String> {
        match self {
            Self::NativeCatalog(catalog) => catalog.key(),
            Self::RetainedPlan(plan) => Ok(plan.definition.id.clone()),
            Self::Statement(statement) => culprit_protocol::capture_digest(&statement.identity),
            Self::Engine(fact) => fact.definition_key(),
        }
    }
    pub fn is_valid(&self) -> bool {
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct ObjectDefinitionRecord {
    pub source: String,
    pub key: String,
    /// Hash of the typed definition, including its native generation and properties.
    pub version: String,
    pub fact: ObjectDefinitionFact,
}
impl ObjectDefinitionRecord {
    /// Live pages and reopened snapshots authenticate the same source, catalog family and plan.
    pub(super) fn require_source(&self, source: &CollectionDescription) -> Result<()> {
        require_rule(
            source
                .observation
                .accepts_snapshot_record(culprit_protocol::TelemetryStream::ObjectDefinitions, &self.source),
            || locate_error!(invalid_page(), "telemetry.export.object_stream_and_source_match"),
        )?;
        self.fact.bind_plan(source)?;
        if let ObjectDefinitionFact::Engine(fact) = &self.fact {
            fact.require_catalog_dataset(source.observation.snapshot_dataset())?;
        }
        Ok(())
    }

    /// The caller owns the row and discards it on failure. Verify the original
    /// identity before redaction, then bind the version of the disclosed payload.
    pub(super) fn normalize_for_export(
        &mut self,
        source: &CollectionDescription,
        profile: &culprit_model::Profile,
    ) -> Result<()> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.fact.redact(profile)?;
        (self.key, self.version) = Self::identity(&self.source, &self.fact)?;
        self.require_source(source)
    }

    pub fn new(source: String, fact: ObjectDefinitionFact) -> Result<Self> {
        let (key, version) = Self::identity(&source, &fact)?;
        Ok(Self { source, key, version, fact })
    }

    fn identity(source: &str, fact: &ObjectDefinitionFact) -> Result<(String, String)> {
        if !valid_key(source) || !fact.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let key = fact.key()?;
        if !valid_digest(&key) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok((key, culprit_protocol::capture_digest(fact)?))
    }

    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && valid_digest(&self.key)
            && valid_digest(&self.version)
            && self.fact.is_valid()
            && self.fact.key().is_ok_and(|key| key == self.key)
            && culprit_model::Digest::json(&self.fact).is_ok_and(|digest| digest == self.version)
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
