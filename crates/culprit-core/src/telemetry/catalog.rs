//! Versioned native catalog facts are definitions, independent of counters and rendered messages.
#[cfg(test)]
export_bindings!(ObjectDefinitionFact, ObjectDefinitionRecord,);

use super::{Deserialize, NativeRetainedPlan, QueryDefinition, Result, Serialize, TS};
use crate::telemetry::valid_key;
use culprit_model::{
    error_detail::CollectionStop,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    valid_digest,
};
#[cfg(test)]
use culprit_mssql_portable::plan::MssqlObjectIdentity;
mod mssql;
pub(in crate::telemetry) use super::primitives::valid_local_time as local_time;
pub(crate) use mssql::MssqlDefinitionFact;
pub use mssql::MssqlIndexPresentation;

use culprit_model::catalog::{CatalogExpression, NativeCatalogDefinition};

/// Bind one selected family row to its admitted database and existing record envelope.
pub fn bind_family_catalog(
    kind: culprit_protocol::CatalogDefinitionKind,
    row: culprit_postgres_knowledge::family::catalog::CatalogRow,
    database_oid: &str,
) -> Result<NativeCatalogDefinition> {
    use culprit_postgres_knowledge::family::catalog::DefinitionIdentity as _;
    if row.definition.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    let definition = row.has_definition.then_some(CatalogExpression {
        native_sha256: None,
        payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    });
    let value = NativeCatalogDefinition {
        identity: NativeIdentity::new(row.native_id).qualified("database_oid", database_oid),
        object_type: kind.object_type().into(),
        properties: row.properties,
        definition,
        predicate: None,
    };
    value.is_valid().then_some(value).ok_or_else(|| CollectionStop::InvalidPage.error())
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
impl ObjectDefinitionFact {
    pub fn key(&self) -> Result<String> {
        match self {
            Self::NativeCatalog(catalog) => catalog.key(),
            Self::RetainedPlan(plan) => Ok(plan.definition.id.clone()),
            Self::Statement(statement) => serde_json::to_vec(&statement.identity)
                .map(|bytes| digest(&bytes))
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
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
            Self::RetainedPlan(plan) => plan.redact(profile),
            Self::Statement(statement) => {
                statement.sql.redact_for_grammar(grammar);
            }
            Self::Engine(fact) => fact.redact_definition(profile)?,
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
    pub(super) fn for_export(&self, profile: &culprit_model::Profile) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut fact = self.fact.clone();
        fact.redact(profile)?;
        Self::new(self.source.clone(), fact)
    }
    pub fn new(source: String, fact: ObjectDefinitionFact) -> Result<Self> {
        let key = fact.key()?;
        let version = digest(
            &serde_json::to_vec(&fact)
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let record = Self { source, key, version, fact };
        if !record.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(record)
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && valid_digest(&self.key)
            && valid_digest(&self.version)
            && self.fact.is_valid()
            && self.fact.key().is_ok_and(|key| key == self.key)
            && serde_json::to_vec(&self.fact).is_ok_and(|bytes| digest(&bytes) == self.version)
    }
}

#[cfg(test)]
mod tests {
    use super::{DefinitionPayload, MssqlObjectIdentity, PayloadUnavailable};
    use culprit_model::catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES};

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

#[cfg(test)]
mod family_catalog_tests {
    use super::{DefinitionPayload, NativeIdentity, PayloadUnavailable, bind_family_catalog};

    use culprit_postgres_knowledge::family::catalog::{CatalogRow, DefinitionKind};

    #[test]
    fn catalog_binding_records_withholding_without_fabricating_a_digest() {
        let row = CatalogRow {
            native_id: "42:1".into(),
            properties: [("column_name".into(), "status".into())].into(),
            definition: None,
            has_definition: true,
        };
        let bound = bind_family_catalog(DefinitionKind::Columns, row.clone(), "12").unwrap();
        assert_eq!(bound.identity, NativeIdentity::new("42:1").qualified("database_oid", "12"));
        assert_eq!(bound.object_type, "column");
        let expression = bound.definition.unwrap();
        assert!(expression.native_sha256.is_none());
        assert_eq!(expression.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
        let private = CatalogRow { definition: Some("'private'".into()), ..row };
        assert!(bind_family_catalog(DefinitionKind::Columns, private, "12").is_err());
    }
}
