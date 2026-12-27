//! Bounded archive artifacts whose portable locators never authorize a native lookup.
use crate::{
    CollectedEvidenceMetrics, DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap, IncidentDatabaseSelector,
    PublishedResourceSelector, WindowNativeClock, invalid_request_field, published_resources::field,
};
use culprit_model::{EngineId, Result, SharedResourceKind, plan::DefinitionPayload, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
pub const MAX_WAREHOUSE_ARTIFACT_REFERENCES: usize = 16;
pub const MAX_WAREHOUSE_ARTIFACT_RECORDS: usize = MAX_WAREHOUSE_ARTIFACT_REFERENCES * 3;
pub const MAX_WAREHOUSE_ARTIFACT_PAYLOADS: usize = 128;
pub const MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS: u32 = 2048;
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseArtifactQuery {
    pub resource: PublishedResourceSelector,
    /// Copied from the selected query/finding/incident. These are locators until original proof succeeds.
    pub references: Vec<DiagnosticEvidenceRef>,
    /// Explicit whole immutable recovery-body opt-in; the existing independent payload budget still applies.
    pub full_payloads: bool,
    pub text: WarehouseArtifactTextRead,
    /// Known content only. A matching SQL digest never establishes an actor, caller or causal role.
    pub expected_sql_sha256: Option<String>,
}
impl WarehouseArtifactQuery {
    pub fn validate(&self) -> Result<()> {
        self.resource.validate()?;
        self.text.validate()?;
        let mut unique = std::collections::BTreeSet::new();
        for reference in &self.references {
            let key = reference.key().map_err(|_| invalid_request_field("references"))?;
            field("references", unique.insert(key))?;
        }
        let is_referenced = |cursor: &WarehouseArtifactTextCursor| {
            let mut captures = self.references.iter().map(|reference| reference.capture_ref().key().ok());
            captures.any(|key| key.as_ref() == Some(&cursor.capture_key))
        };
        field("text", !matches!(&self.text, WarehouseArtifactTextRead::Chunk { cursor } if !is_referenced(cursor)))?;
        field(
            "references",
            (1..=MAX_WAREHOUSE_ARTIFACT_REFERENCES).contains(&self.references.len())
                && self.references.iter().all(DiagnosticEvidenceRef::can_be_opened),
        )?;
        field("expected_sql_sha256", self.expected_sql_sha256.as_deref().is_none_or(valid_digest))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseArtifactTextRead {
    Complete,
    /// Enumerate typed SQL/plan content metadata and return source-generated text continuations.
    Inventory {
        chunk_chars: u32,
    },
    Chunk {
        cursor: WarehouseArtifactTextCursor,
    },
}
impl WarehouseArtifactTextRead {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Complete => Ok(()),
            Self::Inventory { chunk_chars } if (1..=MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS).contains(chunk_chars) => Ok(()),
            Self::Chunk { cursor } => cursor.validate(),
            Self::Inventory { .. } => Err(invalid_request_field("text")),
        }
    }
}
/// Consistency binding only. The same original/manifest/publication/body proof is required for every action.
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseArtifactTextCursor {
    pub binding: String,
    pub reference_key: String,
    pub capture_key: String,
    pub location: String,
    pub payload_sha256: String,
    pub chunk_chars: u32,
    /// None starts at character0. A continuation must prove strictly positive progress within this payload.
    pub previous_character: Option<u32>,
    pub next_character: u32,
}
impl WarehouseArtifactTextCursor {
    pub fn validate(&self) -> Result<()> {
        let progress = match self.previous_character {
            None => self.next_character == 0,
            Some(previous) => previous < self.next_character && self.next_character - previous == self.chunk_chars,
        };
        let digests = [&self.binding, &self.reference_key, &self.capture_key, &self.payload_sha256];
        field(
            "text",
            digests.into_iter().all(|digest| valid_digest(digest))
                && self.location.len() <= 1024
                && self.location.starts_with("/record/")
                && !self.location.chars().any(char::is_control)
                && (1..=MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS).contains(&self.chunk_chars)
                && progress,
        )
    }
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseArtifactText {
    /// The complete validated payload, preserving source restriction/encryption/unavailable state.
    Complete { payload: DefinitionPayload },
    Metadata {
        sha256: String,
        redaction_version: u32,
        bytes: u64,
        characters: u32,
        next: Option<WarehouseArtifactTextCursor>,
    },
    /// A safe Unicode scalar slice of the exact SHA-bound full body. Never a complete DefinitionPayload/plan.
    Chunk {
        sha256: String,
        redaction_version: u32,
        from_character: u32,
        until_character: u32,
        total_characters: u32,
        #[engine_owners(ignore = "a slice of artifact text has no typed owner or interpretation authority")]
        text: String,
        next: Option<WarehouseArtifactTextCursor>,
    },
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseArtifactScope {
    Database {
        database: IncidentDatabaseSelector,
        label: String,
    },
    /// Exact original shared member, without relabeling its SQL as the selected database's population.
    Shared {
        member_id: String,
        member_kind: SharedResourceKind,
    },
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseDefinitionArtifact<Plan> {
    /// Existing inventory location within this original row. Never an OS path, URL or user-supplied lookup.
    pub location: String,
    pub kind: DefinitionContentKind,
    pub label: String,
    pub payload: WarehouseArtifactText,
    pub matches_requested_sql: bool,
    pub plan: Option<Box<Plan>>,
    pub limitations: Vec<String>,
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseArtifactRecord<Plan> {
    pub reference: DiagnosticEvidenceRef,
    pub engine: EngineId,
    pub scope: WarehouseArtifactScope,
    pub source: String,
    pub native_clock: WindowNativeClock,
    pub collected_from: String,
    pub collected_until: String,
    /// Every artifact belongs to this original record; no census participant is guessed from its position.
    pub artifacts: Vec<WarehouseDefinitionArtifact<Plan>>,
    /// Exact source-owned native definition references, not a time/name/handle join.
    pub linked_from: Vec<DiagnosticEvidenceRef>,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseArtifactGap {
    OriginalNotCommitted { capture: DiagnosticCaptureRef },
    OriginalUnavailable { reference: Box<DiagnosticEvidenceRef>, gaps: Vec<EvidenceGap> },
    DefinitionUnavailable { from: Box<DiagnosticEvidenceRef>, content_kind: DefinitionContentKind },
    NoDefinitionPayload { reference: Box<DiagnosticEvidenceRef> },
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[ts(rename = "WarehouseArtifactReportFields", export_to = "protocol/")]
pub struct WarehouseArtifactReport<Plan> {
    pub query: WarehouseArtifactQuery,
    pub records: Vec<WarehouseArtifactRecord<Plan>>,
    pub gaps: Vec<WarehouseArtifactGap>,
    pub qualifications: Vec<String>,
    pub archive_work: CollectedEvidenceMetrics,
}

impl<Plan: Clone> WarehouseArtifactReport<Plan> {
    /// Extract the verified plan artifact matching `target_ref` (directly or via `linked_from`), returning
    /// `(plan, collected_until, limitations)`. Any unreadable reference is an integrity error.
    pub fn verified_plan(
        &self,
        target_ref: &crate::DiagnosticEvidenceRef,
        not_found_message: impl FnOnce() -> String,
    ) -> culprit_model::error::Result<(Plan, String, Vec<String>)> {
        use culprit_model::{error::Error, error_detail::DeliveryProblem};
        let is_the_target = |reference: &crate::DiagnosticEvidenceRef| {
            let can_be_opened = reference.can_be_opened() && target_ref.can_be_opened();
            can_be_opened.then(|| target_ref.means(reference)).ok_or_else(|| DeliveryProblem::Integrity.error())
        };
        for record in &self.records {
            let mut matches_record = false;
            for reference in std::iter::once(&record.reference).chain(&record.linked_from) {
                if is_the_target(reference)? {
                    matches_record = true;
                    break;
                }
            }
            if !matches_record {
                continue;
            }
            for artifact in &record.artifacts {
                if artifact.kind == DefinitionContentKind::Plan
                    && let Some(plan) = &artifact.plan
                {
                    return Ok(((**plan).clone(), record.collected_until.clone(), artifact.limitations.clone()));
                }
            }
        }
        Err(Error::not_found(not_found_message()))
    }
}

/// Semantic content purpose supplied by the ONE typed native payload inventory, never by pointer/text guessing.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DefinitionContentKind {
    Sql,
    Plan,
    Expression,
    Definition,
    Script,
    Hint,
}
impl DefinitionContentKind {
    pub fn label(self) -> String {
        match self {
            Self::Sql => culprit_model::t!("artifact.kind.sql"),
            Self::Plan => culprit_model::t!("artifact.kind.plan"),
            Self::Expression => culprit_model::t!("artifact.kind.expression"),
            Self::Definition => culprit_model::t!("artifact.kind.definition"),
            Self::Script => culprit_model::t!("artifact.kind.script"),
            Self::Hint => culprit_model::t!("artifact.kind.hint"),
        }
    }
}

/// The native field and its canonical payload pointer in an authenticated export.
pub struct DefinitionReference<'a> {
    pub kind: DefinitionContentKind,
    pub pointer: std::borrow::Cow<'static, str>,
    pub payload: &'a DefinitionPayload,
}

/// The text carried by a generic activity, focus or recovery record, and where the record keeps it.
/// The owning engine identifies the location of the record in the serialized evidence.
pub trait StatementPayload {
    fn recorded_text(&self) -> (&'static str, &DefinitionPayload);
}

/// Native owners supply paths relative to their fact. The caller supplies the
/// enclosing record path so the same fields work in every export envelope.
pub struct DefinitionFields<'record, 'path> {
    prefix: &'path str,
    entries: Vec<DefinitionReference<'record>>,
}

impl<'record, 'path> DefinitionFields<'record, 'path> {
    pub fn new(prefix: &'path str) -> Self {
        Self { prefix, entries: Vec::new() }
    }

    pub fn add(
        &mut self,
        kind: DefinitionContentKind,
        path: impl std::fmt::Display,
        payload: &'record DefinitionPayload,
    ) {
        self.entries.push(DefinitionReference { kind, pointer: format!("{}/{path}", self.prefix).into(), payload });
    }

    /// A request has the text of its statement or of its whole batch.
    pub fn add_request(&mut self, path: impl std::fmt::Display, request: &'record impl StatementPayload) {
        let (field, payload) = request.recorded_text();
        self.add(DefinitionContentKind::Sql, format_args!("{path}/{field}"), payload);
    }

    pub fn into_references(self) -> Vec<DefinitionReference<'record>> {
        self.entries
    }
}
