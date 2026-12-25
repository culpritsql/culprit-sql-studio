//! The saved finding binds typed advice to its admitted fragment registry before
//! the finding can be read, independently of field order in the envelope.
use super::{
    DerivedCause, DerivedDiagnosisDescription, DerivedQuery,
    validation::{leave_long_sql_in_original, valid_context, valid_receipts, within_record_limit},
};
use crate::{DiagnosticEvidenceRef, IncidentDatabaseSelector};
use culprit_model::{
    AdviceFragmentSet, EngineId, Profile, Result,
    derived_diagnosis::{DerivedDisplayContext, DerivedGuidance, valid_derived_label as label},
    error_detail::DeliveryProblem,
    finding::Finding,
    sql::{ProseSource, redact_prose_for_grammar},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::num::NonZeroU32;
use ts_rs::TS;

/// The host binds its concrete finding facts, installed advice fragments and disclosure policy.
pub trait RecordedFinding:
    std::ops::Deref<Target = Finding<Self::Facts>> + Serialize + DeserializeOwned + PartialEq
{
    type Facts;
    fn advice_fragments(engine: &str) -> Option<AdviceFragmentSet>;
    fn redact_for_profile(&self, profile: &Profile) -> Result<Self>;
    /// Leave out the least important entries of its lists until it `fits`, and let the finding say so.
    fn make_room(&mut self, fits: &dyn Fn(&Self) -> bool);
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, try_from = "DerivedFindingWire", bound(deserialize = "F: RecordedFinding"))]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedFinding<F> {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    /// Only typed fix SQL needs a fragment registry when a retained row is read without its collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub advice_engine: Option<EngineId>,
    pub finding: F,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    /// How many more source rows the finding rests on than `inputs` has room for. Those that say most are linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unlinked_inputs: Option<NonZeroU32>,
    /// Redacted SQL of a separately established original query, never a query inferred from a label.
    pub query: Option<DerivedQuery>,
    pub cause: Option<DerivedCause>,
    /// Stored fixes are historical guidance. They never authorize execution against current catalog state.
    pub guidance: DerivedGuidance,
}

// The owner can follow the finding in JSON. Do not admit any product text until its
// registry is resolved and checked against the reader's scope.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedFindingWire {
    analysis_id: String,
    database: Option<IncidentDatabaseSelector>,
    display: DerivedDisplayContext,
    advice_engine: Option<EngineId>,
    finding: serde_json::Value,
    inputs: Vec<DiagnosticEvidenceRef>,
    unlinked_inputs: Option<NonZeroU32>,
    query: Option<DerivedQuery>,
    cause: Option<DerivedCause>,
    guidance: DerivedGuidance,
}

impl<F: RecordedFinding> TryFrom<DerivedFindingWire> for DerivedFinding<F> {
    type Error = culprit_model::error::Error;
    fn try_from(wire: DerivedFindingWire) -> Result<Self> {
        let finding = read_finding(wire.finding, wire.advice_engine.as_ref())?;
        Ok(Self {
            analysis_id: wire.analysis_id,
            database: wire.database,
            display: wire.display,
            advice_engine: wire.advice_engine,
            finding,
            inputs: wire.inputs,
            unlinked_inputs: wire.unlinked_inputs,
            query: wire.query,
            cause: wire.cause,
            guidance: wire.guidance,
        })
    }
}

fn read_finding<F: RecordedFinding>(value: serde_json::Value, owner: Option<&EngineId>) -> Result<F> {
    let fragments = owner
        .map(|engine| culprit_model::advice_sql::resolve_stored_advice_fragments(engine, F::advice_fragments))
        .transpose()?;
    let finding = culprit_model::with_optional_engine_advice_fragments(owner.map(EngineId::as_str), fragments, || {
        serde_json::from_value::<F>(value)
    })
    .map_err(|_| invalid())?;
    if has_typed_advice(&finding) != owner.is_some() {
        return Err(invalid());
    }
    Ok(finding)
}

fn has_typed_advice<F: RecordedFinding>(finding: &F) -> bool {
    use culprit_model::SuggestedSql;
    matches!(
        finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
        Some(SuggestedSql::Advice(_) | SuggestedSql::Statement { follow_up: Some(_), .. })
    )
}

impl<F: RecordedFinding> DerivedFinding<F> {
    pub fn require_advice_owner(&self, owner: &EngineId) -> Result<()> {
        let expected = has_typed_advice(&self.finding).then_some(owner);
        (self.advice_engine.as_ref() == expected).then_some(()).ok_or_else(invalid)
    }

    fn has_canonical_finding(&self) -> bool {
        serde_json::to_value(&self.finding).is_ok_and(|value| {
            read_finding::<F>(value, self.advice_engine.as_ref()).is_ok_and(|canonical| canonical == self.finding)
        })
    }

    pub fn redact_for_profile(&mut self, profile: &Profile) -> Result<()> {
        self.require_advice_owner(profile.id)?;
        self.finding = self.finding.redact_for_profile(profile)?;
        self.project_links(profile);
        Ok(())
    }

    /// The catalog-bound finding itself may already have been projected against its source snapshot.
    pub fn project_links(&mut self, profile: &Profile) {
        self.advice_engine = has_typed_advice(&self.finding).then(|| profile.id.clone());
        let grammar = profile.grammar();
        if let Some(query) = &mut self.query {
            query.sql.redact_for_grammar(grammar);
            leave_long_sql_in_original(&mut query.sql);
        }
        if let Some(cause) = &mut self.cause {
            cause.summary = redact_prose_for_grammar(&cause.summary, grammar, ProseSource::Engine);
        }
    }

    /// The one structural roster; each consumer still authenticates the exact original row independently.
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs
            .iter()
            .chain(self.query.iter().map(|query| &query.reference))
            .chain(self.cause.iter().flat_map(|cause| cause.evidence.iter()))
    }

    /// Tell every reader of the links that the list isn't complete.
    pub fn unlinked_note(&self) -> Option<String> {
        let more = self.unlinked_inputs?.get();
        let count = culprit_model::format::digits(more.to_string());
        Some(culprit_model::t!("window.reader.unlinked_inputs", n = more, count = count))
    }

    pub fn key(&self) -> String {
        self.finding.id.to_string()
    }

    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, &self.display)
            && label(&self.finding.id)
            && label(&self.finding.check)
            && valid_receipts(&self.inputs)
            && self.finding.metrics.iter().all(|metric| metric.value.is_finite())
            && self.has_canonical_finding()
            && self.finding.impact.score.is_finite()
            && self.finding.impact.db_time_share.is_none_or(f64::is_finite)
            && self.finding.impact.time_ms_per_day.is_none_or(f64::is_finite)
            && self.query.as_ref().is_none_or(DerivedQuery::is_valid)
            && self.cause.as_ref().is_none_or(DerivedCause::is_valid)
            && within_record_limit(self)
    }

    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && self.referenced_evidence().all(|reference| description.contains_capture_for(reference))
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::InvalidContract.error()
}
