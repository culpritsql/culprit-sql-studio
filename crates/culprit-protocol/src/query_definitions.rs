//! Stable native definition namespaces and their exact, source-bound statement links.
//! Availability and sharing policy may change the body, never the identity of a definition.

use crate::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use culprit_model::{
    NativeValue, OriginalDigest, Result,
    error_detail::CollectionStop,
    identity::{NativePlanIdentity, NativeQueryIdentity, native_properties_valid},
    native_counters::NativeCounterSet,
    plan::DefinitionPayload,
    runtime_measurement::StatementReferences,
    valid_digest,
    workload::StatementOrigin,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod hydration;
pub mod seen;

#[cfg(test)]
mod retained_plan_tests;
#[cfg(test)]
mod variant_tests;

/// The installed fact owns its native identity and how its body may be shared.
/// The record owns the source-qualified key and version of that exact body.
pub trait VersionedDefinition: Serialize {
    fn key(&self) -> Result<String>;
    fn is_valid(&self) -> bool;
    fn redact(&mut self, profile: &culprit_model::Profile) -> Result<()>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ObjectDefinitionRecord<Fact> {
    pub source: String,
    pub key: String,
    /// Hash of the typed definition, including its native generation and properties. It covers the digests of the texts
    /// before their values were masked, so a changed value is another version, and a guess of the value could be tested.
    pub version: OriginalDigest,
    pub fact: Fact,
}

impl<Fact: VersionedDefinition> ObjectDefinitionRecord<Fact> {
    pub fn new(source: String, fact: Fact) -> Result<Self> {
        let (key, version) = Self::identity(&source, &fact)?;
        Ok(Self { source, key, version, fact })
    }

    fn identity(source: &str, fact: &Fact) -> Result<(String, OriginalDigest)> {
        if !culprit_model::ids::valid_evidence_key(source) || !fact.is_valid() {
            return Err(crate::invalid_page());
        }
        let key = fact.key()?;
        if !valid_digest(&key) {
            return Err(crate::invalid_page());
        }
        Ok((key, crate::capture_digest(fact)?.into()))
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.key)
            && self.version.is_valid()
            && Self::identity(&self.source, &self.fact)
                .is_ok_and(|(key, version)| key == self.key && version == self.version)
    }

    /// The caller owns the row and discards it on failure. Verify the original
    /// identity before redaction, then seal the version of the disclosed payload.
    pub fn normalize_for_export(&mut self, profile: &culprit_model::Profile) -> Result<()> {
        if !self.is_valid() {
            return Err(crate::invalid_page());
        }
        self.fact.redact(profile)?;
        (self.key, self.version) = Self::identity(&self.source, &self.fact)?;
        Ok(())
    }
}

/// The source owns its focus and epoch. It must reject unqualified partitions
/// before deriving an identity, even when the expected row is unavailable.
pub trait DefinitionSource {
    fn scoped_definition(&self, domain: &'static str, identity: &impl Serialize) -> Result<String>;
}

pub trait NativeDefinitionIdentity {
    fn definition_id(&self, source: &impl DefinitionSource) -> Result<String>;
}

impl NativeDefinitionIdentity for NativeQueryIdentity {
    fn definition_id(&self, source: &impl DefinitionSource) -> Result<String> {
        source.scoped_definition("query-definition-v2", self)
    }
}

impl NativeDefinitionIdentity for NativePlanIdentity {
    fn definition_id(&self, source: &impl DefinitionSource) -> Result<String> {
        source.scoped_definition("plan-definition-v2", self)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryDefinition {
    pub id: String,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub identity: NativeQueryIdentity,
    /// Native child/dispatcher relationship observed with this exact query definition. No parent runtime is implied.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub variant_family: Option<culprit_model::workload::QueryVariantFamily>,
    /// Native context settings are opaque source facts, independent of localized labels.
    pub context: std::collections::BTreeMap<String, NativeValue>,
    pub context_available: bool,
    pub source_text_bytes: Option<String>,
    pub sql: DefinitionPayload,
}

impl QueryDefinition {
    /// Canonical field in a captured telemetry record and its analytical payload inventory.
    pub const PAYLOAD_POINTER: &'static str = "/record/data/sql";
    /// The name of an object with its schema can have 257 characters of up to three bytes.
    pub const MAX_CONTEXT_VALUE_BYTES: usize = 1024;

    /// Exact native definition namespace only. Payload availability and wrapper hashes cannot repair a foreign ID.
    pub fn matches_source(&self, source: &impl DefinitionSource) -> Result<bool> {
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
            && self
                .context
                .iter()
                .all(|(name, value)| name.len() <= 64 && value.for_the_server().len() <= Self::MAX_CONTEXT_VALUE_BYTES)
    }
}

/// What one read of a query history has of the queries of a database, each with the receipt of its row.
pub struct RecordedDefinitions<'a> {
    pub database: &'a str,
    pub capture: &'a DiagnosticCaptureRef,
    pub queries: &'a [(&'a QueryDefinition, DiagnosticEvidenceRef)],
    pub plans: &'a [(&'a PlanDefinition, DiagnosticEvidenceRef)],
    /// These are all queries that the history had then. Only then a missing one says anything.
    pub complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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

impl PlanDefinition {
    /// Canonical field in a captured telemetry record and its analytical payload inventory.
    pub const PAYLOAD_POINTER: &'static str = "/record/data/plan";

    /// The plan and its optional query reference have different namespaces.
    /// A valid plan identity cannot supply or repair a missing parent link.
    pub fn require_source(&self, source: &impl DefinitionSource) -> Result<()> {
        if self.id != self.identity.definition_id(source)? {
            return Err(culprit_model::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.export.plan_definition_id_matches"
            ));
        }
        if let Some(parent) = &self.query_definition_id
            && *parent != self.identity.query.definition_id(source)?
        {
            return Err(culprit_model::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.export.plan_query_definition_id_matches"
            ));
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.id)
            && self.query_definition_id.as_deref().is_none_or(valid_digest)
            && self.identity.is_valid()
            && self.plan.is_valid()
            && self.engine_version.as_ref().is_none_or(|version| !version.is_empty() && version.len() <= 128)
            && native_properties_valid(&self.native_properties)
    }
}

/// Native plan-cache counters have a lifetime independent of a statement’s running totals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct NativeRetainedPlan {
    pub definition: PlanDefinition,
    pub counters: NativeCounterSet,
    pub first_used: Option<String>,
    pub last_used: Option<String>,
}

impl NativeRetainedPlan {
    pub fn is_valid(&self) -> bool {
        self.definition.is_valid()
            && self.counters.identity.id == self.definition.id
            && self.counters.is_valid()
            && self.valid_lifetime()
    }

    fn valid_lifetime(&self) -> bool {
        use culprit_model::time::{ObservationBounds, parse_utc_instant};
        match (self.first_used.as_deref(), self.last_used.as_deref()) {
            (Some(first), Some(last)) => ObservationBounds::new(first, last).is_some(),
            (Some(at), None) | (None, Some(at)) => parse_utc_instant(at).is_ok(),
            (None, None) => true,
        }
    }
}

pub trait StatementReferencesExt {
    /// The native identity can exist without a captured definition. These conversions do not authenticate it.
    fn query_identity(&self) -> Option<NativeQueryIdentity>;
    fn plan_identity(&self) -> Option<NativePlanIdentity>;

    fn bind_query_definition<'a>(
        &self,
        source: &impl DefinitionSource,
        definition: Option<&'a QueryDefinition>,
    ) -> Result<Option<&'a QueryDefinition>>;
    fn bind_plan_definition<'a>(
        &self,
        source: &impl DefinitionSource,
        definition: Option<&'a PlanDefinition>,
    ) -> Result<Option<&'a PlanDefinition>>;
}

impl StatementReferencesExt for StatementReferences {
    fn query_identity(&self) -> Option<NativeQueryIdentity> {
        let native = &self.query.as_ref()?.native;
        Some(NativeQueryIdentity { query_id: native.id.clone(), qualifiers: native.qualifiers.clone() })
    }

    fn plan_identity(&self) -> Option<NativePlanIdentity> {
        let native = &self.plan.as_ref()?.native;
        Some(NativePlanIdentity {
            plan_id: native.id.clone(),
            qualifiers: native.qualifiers.clone(),
            query: self.query_identity()?,
        })
    }

    /// One pure source-scoped definition binding, reused by workload joins and archive detail links.
    /// A numerically equal identifier in another incarnation/namespace is never a fallback.
    fn bind_query_definition<'a>(
        &self,
        source: &impl DefinitionSource,
        definition: Option<&'a QueryDefinition>,
    ) -> Result<Option<&'a QueryDefinition>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let Some(reference) = &self.query else { return Ok(None) };
        let Some(id) = &reference.definition_id else { return Ok(None) };
        let identity =
            self.query_identity().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if identity.definition_id(source)? != *id
            || definition.is_some_and(|value| value.id != *id || value.identity != identity)
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(definition)
    }
    fn bind_plan_definition<'a>(
        &self,
        source: &impl DefinitionSource,
        definition: Option<&'a PlanDefinition>,
    ) -> Result<Option<&'a PlanDefinition>> {
        self.bind_query_definition(source, None)?;
        let Some(query) = &self.query else { return Ok(None) };
        let Some(query_id) = &query.definition_id else { return Ok(None) };
        let Some(reference) = &self.plan else { return Ok(None) };
        let Some(id) = &reference.definition_id else { return Ok(None) };
        let identity =
            self.plan_identity().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if identity.definition_id(source)? != *id
            || definition.is_some_and(|value| {
                value.id != *id
                    || value.identity != identity
                    || value.query_definition_id.as_ref().is_some_and(|parent| parent != query_id)
            })
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        // An independent cache entry is retained context, not this runtime's definition namespace.
        Ok(definition.filter(|value| value.query_definition_id.as_ref() == Some(query_id)))
    }
}
