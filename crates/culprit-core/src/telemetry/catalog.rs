//! Versioned native catalog facts are definitions, independent of counters and rendered messages.
use super::*;
mod mssql;
pub(in crate::telemetry) use super::primitives::valid_local_time as local_time;
pub(in crate::telemetry) use mssql::mssql_datetime;
pub use mssql::{MssqlCatalogAvailability, MssqlConstraintIssueFields, MssqlIndexPresentation};

pub const MAX_CATALOG_EXPRESSION_BYTES: usize = 16 * 1024;

/// A bounded catalog expression retains its native version independently of redacted literals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CatalogExpression {
    pub native_sha256: Option<String>,
    pub payload: DefinitionPayload,
}
impl CatalogExpression {
    pub fn sql_for_grammar(raw: &str, grammar: &crate::dialect::GrammarProfile, maximum_bytes: usize) -> Self {
        Self::new(raw, maximum_bytes, |text| DefinitionPayload::sql_with_grammar(text, grammar))
    }
    pub fn partition_bound_for_grammar(
        raw: &str,
        grammar: &crate::dialect::GrammarProfile,
        maximum_bytes: usize,
    ) -> Self {
        Self::new(raw, maximum_bytes, |text| DefinitionPayload::partition_bound_for_grammar(text, grammar))
    }
    fn new(raw: &str, maximum_bytes: usize, redact: impl FnOnce(&str) -> DefinitionPayload) -> Self {
        let maximum_bytes = maximum_bytes.min(MAX_CATALOG_EXPRESSION_BYTES);
        if raw.len() > maximum_bytes {
            return Self {
                native_sha256: None,
                payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
            };
        }
        Self { native_sha256: Some(digest(raw.as_bytes())), payload: Self::bounded_payload(raw, maximum_bytes, redact) }
    }
    fn bounded_payload(
        raw: &str,
        maximum_bytes: usize,
        redact: impl FnOnce(&str) -> DefinitionPayload,
    ) -> DefinitionPayload {
        let payload = redact(raw);
        if matches!(&payload, DefinitionPayload::Available { text, .. } if text.len() > maximum_bytes) {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
        } else {
            payload
        }
    }
    pub fn is_valid(&self) -> bool {
        self.native_sha256.as_deref().is_none_or(valid_digest)
            && self.payload.is_valid()
            && match &self.payload {
                DefinitionPayload::Available { text, .. } => {
                    self.native_sha256.is_some() && text.len() <= MAX_CATALOG_EXPRESSION_BYTES
                }
                DefinitionPayload::Unavailable { .. } => true,
            }
    }
    pub(crate) fn redact(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            self.payload = Self::bounded_payload(text, MAX_CATALOG_EXPRESSION_BYTES, |raw| {
                DefinitionPayload::sql_with_grammar(raw, grammar)
            });
        }
    }
    pub(in crate::telemetry) fn redact_partition_bound(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            self.payload = Self::bounded_payload(text, MAX_CATALOG_EXPRESSION_BYTES, |raw| {
                DefinitionPayload::partition_bound_for_grammar(raw, grammar)
            });
        }
    }
}

/// Exact native catalog attributes. SQL is retained only in the inventoried expression fields.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeCatalogDefinition {
    pub identity: NativeIdentity,
    pub object_type: String,
    pub properties: std::collections::BTreeMap<String, String>,
    pub definition: Option<CatalogExpression>,
    pub predicate: Option<CatalogExpression>,
}
impl NativeCatalogDefinition {
    /// Bind one selected family row to its admitted database and existing record envelope.
    pub fn from_family_catalog(
        kind: culprit_protocol::CatalogDefinitionKind,
        row: culprit_postgres_knowledge::family::catalog::CatalogRow,
        database_oid: &str,
    ) -> Result<Self> {
        use culprit_postgres_knowledge::family::catalog::DefinitionIdentity as _;
        if row.definition.is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let definition = row.has_definition.then_some(CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        });
        let value = Self {
            identity: NativeIdentity::new(row.native_id).qualified("database_oid", database_oid),
            object_type: kind.object_type().into(),
            properties: row.properties,
            definition,
            predicate: None,
        };
        value.is_valid().then_some(value).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&self.identity)
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && valid_key(&self.object_type)
            && self.properties.len() <= 64
            && self.properties.iter().all(|(key, value)| valid_key(key) && value.len() <= 16 * 1024)
            && [&self.definition, &self.predicate].into_iter().flatten().all(|value| value.is_valid())
    }
    pub(crate) fn redact(&mut self, grammar: &crate::dialect::GrammarProfile) {
        for expression in [&mut self.definition, &mut self.predicate].into_iter().flatten() {
            expression.redact(grammar);
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeCatalogCounters {
    pub catalog: NativeCatalogDefinition,
    pub counters: NativeCounterSet,
}
impl NativeCatalogCounters {
    pub fn is_valid(&self) -> bool {
        self.catalog.is_valid() && self.counters.is_valid() && self.catalog.identity == self.counters.identity
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
                .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error())),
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
    fn redact(&mut self, profile: &crate::Profile) -> Result<()> {
        let grammar = profile.grammar();
        match self {
            Self::NativeCatalog(catalog) => catalog.redact(grammar),
            Self::RetainedPlan(plan) => plan.redact(profile),
            Self::Statement(statement) => {
                if let DefinitionPayload::Available { text, .. } = &statement.sql {
                    statement.sql = DefinitionPayload::sql_with_grammar(text, grammar);
                }
            }
            Self::Engine(fact) => fact.redact_definition(profile)?,
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ObjectDefinitionRecord {
    pub source: String,
    pub key: String,
    /// Hash of the typed definition, including its native generation and properties.
    pub version: String,
    pub fact: ObjectDefinitionFact,
}
impl ObjectDefinitionRecord {
    pub(super) fn for_export(&self, profile: &crate::Profile) -> Result<Self> {
        if !self.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut fact = self.fact.clone();
        fact.redact(profile)?;
        Self::new(self.source.clone(), fact)
    }
    pub fn new(source: String, fact: ObjectDefinitionFact) -> Result<Self> {
        let key = fact.key()?;
        let version =
            digest(&serde_json::to_vec(&fact).map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?);
        let record = Self { source, key, version, fact };
        if !record.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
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
    use super::*;
    #[test]
    fn catalog_expressions_keep_native_versions_and_bound_bodies() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let mssql_grammar = crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).grammar();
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
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        for limit in [MAX_CATALOG_EXPRESSION_BYTES, 1024] {
            let raw = "''+".repeat((limit - 2) / 3) + "''";
            assert!(raw.len() <= limit);
            let expression = CatalogExpression::sql_for_grammar(
                &raw,
                crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).grammar(),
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
    use super::*;
    use culprit_postgres_knowledge::family::catalog::{CatalogRow, DefinitionKind};

    #[test]
    fn catalog_binding_records_withholding_without_fabricating_a_digest() {
        let row = CatalogRow {
            native_id: "42:1".into(),
            properties: [("column_name".into(), "status".into())].into(),
            definition: None,
            has_definition: true,
        };
        let bound = NativeCatalogDefinition::from_family_catalog(DefinitionKind::Columns, row.clone(), "12").unwrap();
        assert_eq!(bound.identity, NativeIdentity::new("42:1").qualified("database_oid", "12"));
        assert_eq!(bound.object_type, "column");
        let expression = bound.definition.unwrap();
        assert!(expression.native_sha256.is_none());
        assert_eq!(expression.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
        let private = CatalogRow { definition: Some("'private'".into()), ..row };
        assert!(NativeCatalogDefinition::from_family_catalog(DefinitionKind::Columns, private, "12").is_err());
    }
}
