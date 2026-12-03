//! Source identity is separate from payload availability and redacted representation.
#[cfg(feature = "telemetry")]
use super::{CollectionDescription, CollectionStop};
use super::{digest, valid_digest};
use crate::Engine;
#[cfg(feature = "telemetry")]
use crate::Result;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(all(test, feature = "telemetry"))]
#[path = "definitions/source_tests.rs"]
mod source_tests;
#[cfg(all(test, feature = "telemetry"))]
#[path = "definitions/variant_tests.rs"]
mod variant_tests;

#[cfg(feature = "telemetry")]
mod mssql;
#[cfg(feature = "telemetry")]
pub use mssql::{
    query_store_database_namespace, query_store_query_identity_is_complete, query_store_query_incarnation_key,
};

pub const REDACTION_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeQueryIdentity {
    pub query_id: String,
    pub qualifiers: std::collections::BTreeMap<String, String>,
}
impl NativeQueryIdentity {
    #[cfg(feature = "telemetry")]
    pub(crate) fn statement_counter_key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn native(&self) -> super::NativeIdentity {
        super::NativeIdentity { id: self.query_id.clone(), qualifiers: self.qualifiers.clone() }
    }
    #[cfg(feature = "telemetry")]
    pub fn definition_id(&self, source: &CollectionDescription) -> Result<String> {
        if !source.is_partition_qualified() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        source.scoped_id("query-definition-v2", self)
    }
    pub fn is_valid(&self) -> bool {
        super::valid_key(&self.query_id) && super::native_identity::native_properties_valid(&self.qualifiers)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativePlanIdentity {
    pub plan_id: String,
    pub query: NativeQueryIdentity,
    pub qualifiers: std::collections::BTreeMap<String, String>,
}
impl NativePlanIdentity {
    pub fn native(&self) -> super::NativeIdentity {
        super::NativeIdentity { id: self.plan_id.clone(), qualifiers: self.qualifiers.clone() }
    }
    #[cfg(feature = "telemetry")]
    pub fn definition_id(&self, source: &CollectionDescription) -> Result<String> {
        if !source.is_partition_qualified() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        source.scoped_id("plan-definition-v2", self)
    }
    pub fn is_valid(&self) -> bool {
        super::valid_key(&self.plan_id)
            && super::native_identity::native_properties_valid(&self.qualifiers)
            && self.query.is_valid()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PayloadUnavailable {
    Missing,
    Restricted,
    Encrypted,
    Oversized,
    RedactionFailed,
    NotCollected,
    SourceUnavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DefinitionPayload {
    Available {
        #[engine_owners(ignore = "opaque retained text from the enclosing record's admitted source")]
        text: String,
        sha256: String,
        redaction_version: u32,
    },
    Unavailable {
        reason: PayloadUnavailable,
    },
}

impl DefinitionPayload {
    pub fn partition_bound(raw: &str, engine: Engine) -> Self {
        Self::partition_bound_for_grammar(raw, engine.grammar())
    }

    pub fn partition_bound_for_grammar(raw: &str, grammar: &crate::dialect::GrammarProfile) -> Self {
        Self::available(crate::redact::redact_partition_bound_for_grammar(raw, grammar))
    }
    pub fn sql(raw: &str, engine: Engine) -> Self {
        Self::sql_with_grammar(raw, engine.grammar())
    }
    /// Redact an observed statement using the admitted grammar of its capture.
    pub fn sql_with_grammar(raw: &str, grammar: &crate::dialect::GrammarProfile) -> Self {
        Self::available(crate::redact::redact_sql_with_grammar(raw, grammar))
    }
    pub fn plan(raw: &str, engine: Engine) -> Self {
        Self::plan_for_profile(raw, engine.spec())
    }

    // Raw retained text is owned by the source, before a parsed plan view exists.
    pub(super) fn plan_for_profile(raw: &str, profile: &crate::Profile) -> Self {
        let text = crate::redact::redact_native_for_profile(raw, profile);
        Self::redacted_plan(raw, text, profile.native_plan_extension())
    }
    /// Both the native text and the policy must come from the same checked plan view.
    pub fn plan_in(raw: &str, policy: crate::PlanPolicy) -> Self {
        let text = crate::redact::redact_native_in(raw, policy);
        Self::redacted_plan(raw, text, policy.native_plan_extension())
    }
    fn redacted_plan(raw: &str, text: String, extension: Option<&str>) -> Self {
        // A failed XML redaction returns an inert comment. It is not an available plan.
        if (extension == Some("sqlplan") || raw.trim_start_matches('\u{feff}').trim_start().starts_with('<'))
            && !crate::redact::is_showplan_xml_document(&text)
        {
            return Self::Unavailable { reason: PayloadUnavailable::RedactionFailed };
        }
        Self::available(text)
    }
    fn available(text: String) -> Self {
        Self::Available { sha256: digest(text.as_bytes()), text, redaction_version: REDACTION_VERSION }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Available { text, sha256, redaction_version } => {
                *redaction_version == REDACTION_VERSION && valid_digest(sha256) && *sha256 == digest(text.as_bytes())
            }
            Self::Unavailable { .. } => true,
        }
    }
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

/// Native provenance is a fact, independent of redacted text and analytical workload selection.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum StatementOrigin {
    Application,
    CulpritMonitoring,
    Culprit,
    EngineInternal,
    Unknown,
}
impl StatementOrigin {
    pub fn is_culprit(self) -> bool {
        matches!(self, Self::CulpritMonitoring | Self::Culprit)
    }
    /// Only SQL comments establish a marker. A literal containing the same words is application data.
    pub fn from_sql(text: Option<&str>, engine: Engine) -> (Self, Option<String>) {
        text.map_or((Self::Unknown, None), |text| Self::from_sql_for_grammar(text, engine.grammar()))
    }

    pub fn from_sql_for_grammar(text: &str, grammar: &crate::dialect::GrammarProfile) -> (Self, Option<String>) {
        let Ok(Some(comments)) = crate::sql::block_comments_for_grammar(text, grammar) else {
            return (Self::Unknown, None);
        };
        let origin = if comments.contains(&"/* culprit:monitor */") {
            Self::CulpritMonitoring
        } else if comments.contains(&"/* culprit */") {
            Self::Culprit
        } else {
            Self::Application
        };
        let template = (origin == Self::CulpritMonitoring)
            .then(|| {
                comments.iter().find_map(|comment| {
                    comment
                        .strip_prefix("/* culprit:template:")
                        .and_then(|value| value.strip_suffix(" */"))
                        .filter(|value| valid_digest(value))
                        .map(str::to_owned)
                })
            })
            .flatten();
        (origin, template)
    }
}

#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct QueryDefinition {
    pub id: String,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub identity: NativeQueryIdentity,
    /// Native child/dispatcher relationship observed with this exact query definition. No parent runtime is implied.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub variant_family: Option<crate::QueryVariantFamily>,
    /// Native context settings are opaque source facts, independent of localized labels.
    pub context: std::collections::BTreeMap<String, String>,
    pub context_available: bool,
    pub source_text_bytes: Option<String>,
    pub sql: DefinitionPayload,
}

#[cfg(feature = "telemetry")]
impl QueryDefinition {
    /// Exact native definition namespace only. Payload availability and wrapper hashes cannot repair a foreign ID.
    pub(super) fn matches_source(&self, source: &CollectionDescription) -> Result<bool> {
        Ok(self.id == self.identity.definition_id(source)?)
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.id)
            && self.identity.is_valid()
            && self.variant_family.as_ref().is_none_or(|family| family.is_valid() && family.variant == self.identity)
            && self.monitoring_template_id.as_deref().is_none_or(valid_digest)
            && (self.monitoring_template_id.is_none() || self.origin == StatementOrigin::CulpritMonitoring)
            && self.sql.is_valid()
            && self.context.len() <= 32
            && self.context.iter().all(|(name, value)| name.len() <= 64 && value.len() <= 128)
    }
}

#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PlanDefinition {
    pub id: String,
    pub identity: NativePlanIdentity,
    /// Absent when this native cache does not share a definition namespace with statement statistics.
    pub query_definition_id: Option<String>,
    pub engine_version: Option<String>,
    pub native_properties: std::collections::BTreeMap<String, String>,
    pub source_text_bytes: Option<String>,
    pub plan: DefinitionPayload,
}

#[cfg(feature = "telemetry")]
impl PlanDefinition {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.id)
            && self.query_definition_id.as_deref().is_none_or(valid_digest)
            && self.identity.is_valid()
            && self.plan.is_valid()
            && self.engine_version.as_ref().is_none_or(|version| !version.is_empty() && version.len() <= 128)
            && super::native_identity::native_properties_valid(&self.native_properties)
    }
}

#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReferenceCoverage {
    pub queries: DefinitionCoverage,
    pub plans: DefinitionCoverage,
    pub unavailable_payloads: u32,
    /// The source was rechecked, its roster is exact, and every supplied definition ID closes exactly.
    /// Explicitly unresolved native references do not prevent physical retention or transport.
    pub integrity_complete: bool,
    /// All required native query and plan references are resolved. This is independent of file membership.
    pub complete: bool,
    pub activity: Option<super::ActivityReferenceCoverage>,
}
#[cfg(feature = "telemetry")]
impl ReferenceCoverage {
    pub fn is_valid(&self) -> bool {
        self.queries.is_valid()
            && self.plans.is_valid()
            && self.complete == (self.integrity_complete && self.queries.complete() && self.plans.complete())
            && (!self.integrity_complete || self.activity.as_ref().is_none_or(|activity| activity.complete))
    }
}

/// Counts definition references; an unresolved query with no native identity is counted per native measurement.
#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DefinitionCoverage {
    pub required: u32,
    pub resolved: u32,
    pub unresolved: u32,
}
#[cfg(feature = "telemetry")]
impl DefinitionCoverage {
    pub fn is_valid(&self) -> bool {
        self.resolved.checked_add(self.unresolved) == Some(self.required)
    }
    pub fn complete(&self) -> bool {
        self.required == self.resolved && self.unresolved == 0
    }
}

#[cfg(all(test, feature = "telemetry"))]
mod coverage_tests {
    use super::*;

    #[test]
    fn informational_integrity_cannot_be_promoted_to_resolved_coverage() {
        let mut coverage = ReferenceCoverage {
            queries: DefinitionCoverage { required: 1, resolved: 0, unresolved: 1 },
            integrity_complete: true,
            ..Default::default()
        };
        assert!(coverage.is_valid());
        assert!(!coverage.complete);
        coverage.complete = true;
        assert!(!coverage.is_valid());
        coverage.queries = DefinitionCoverage { required: 1, resolved: 1, unresolved: 0 };
        assert!(coverage.is_valid());
        coverage.activity = Some(super::super::ActivityReferenceCoverage { observations: 1, complete: false });
        assert!(!coverage.is_valid(), "informational reference handling never bypasses the native Activity roster");
    }

    #[test]
    fn inconsistent_or_overflowed_reference_counts_cannot_attest_integrity() {
        for queries in [
            DefinitionCoverage { required: 1, resolved: 1, unresolved: 1 },
            DefinitionCoverage { required: 0, resolved: u32::MAX, unresolved: 1 },
        ] {
            let coverage = ReferenceCoverage { queries, integrity_complete: true, ..Default::default() };
            assert!(!coverage.is_valid());
        }
    }
}

#[cfg(test)]
mod grammar_payload_tests {
    use super::*;

    #[test]
    fn scoped_statement_payload_matches_saved_for_each_engine() {
        let answers = [
            r#"Available { text: "SELECT '?', \"quoted\" FROM orders WHERE id = ?", sha256: "1b835cc442d37993e2a16199673d0a497d7c600d52ccca025a83a26362fe5f86", redaction_version: 1 }"#,
            r#"Available { text: "SELECT '?', \"?\" FROM orders WHERE id = ?", sha256: "cb7cabee5416796af52bdafe0cc35657baad97a0b53da4979dc337c738538033", redaction_version: 1 }"#,
        ];
        let mut expected = [0, 0, 0, 1, 0, 0].into_iter().map(|index| answers[index]);
        for owner in crate::builtin_roster().engines() {
            let text = "SELECT 'sample', \"quoted\" FROM orders WHERE id = 42";
            assert_eq!(
                format!("{:?}", DefinitionPayload::sql_with_grammar(text, owner.grammar())),
                expected.next().unwrap(),
                "{owner:?}"
            );
        }
        assert!(expected.next().is_none());
    }
}
