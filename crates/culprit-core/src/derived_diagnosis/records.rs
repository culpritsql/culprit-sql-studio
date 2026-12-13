use super::{DerivedChange, DerivedIncident, Deserialize, Finding, Result, Serialize, TS, TelemetryRecord, invalid};
use culprit_model::derived_diagnosis::{DerivedDisplayContext, DerivedGuidance};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector,
    derived_diagnosis::{DerivedCause, DerivedDiagnosisDescription, DerivedQuery},
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, try_from = "DerivedFindingWire")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct DerivedFinding {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    /// Only typed fix SQL needs a fragment registry when a retained row is read without its collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub advice_engine: Option<culprit_model::EngineId>,
    pub finding: Finding,
    pub inputs: Vec<DiagnosticEvidenceRef>,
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
    advice_engine: Option<culprit_model::EngineId>,
    finding: serde_json::Value,
    inputs: Vec<DiagnosticEvidenceRef>,
    query: Option<DerivedQuery>,
    cause: Option<DerivedCause>,
    guidance: DerivedGuidance,
}

impl TryFrom<DerivedFindingWire> for DerivedFinding {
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
            query: wire.query,
            cause: wire.cause,
            guidance: wire.guidance,
        })
    }
}

fn read_finding(value: serde_json::Value, owner: Option<&culprit_model::EngineId>) -> Result<Finding> {
    let fragments = owner
        .map(|engine| {
            culprit_model::advice_sql::resolve_stored_advice_fragments(
                engine,
                crate::engines::advice_fragments_for_read,
            )
        })
        .transpose()?;
    let finding = culprit_model::with_optional_engine_advice_fragments(
        owner.map(culprit_model::EngineId::as_str),
        fragments,
        || serde_json::from_value::<Finding>(value),
    )
    .map_err(|_| invalid())?;
    if has_typed_advice(&finding) != owner.is_some() {
        return Err(invalid());
    }
    Ok(finding)
}

fn has_typed_advice(finding: &Finding) -> bool {
    use culprit_model::SuggestedSql;
    matches!(
        finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
        Some(SuggestedSql::Advice(_) | SuggestedSql::Statement { follow_up: Some(_), .. })
    )
}

impl DerivedFinding {
    pub(super) fn bind_advice_owner(&mut self, profile: &culprit_model::Profile) {
        self.advice_engine = has_typed_advice(&self.finding).then(|| profile.id.clone());
    }

    pub(crate) fn require_advice_owner(&self, owner: &culprit_model::EngineId) -> Result<()> {
        let expected = has_typed_advice(&self.finding).then_some(owner);
        (self.advice_engine.as_ref() == expected).then_some(()).ok_or_else(invalid)
    }

    pub(super) fn has_canonical_finding(&self) -> bool {
        serde_json::to_value(&self.finding).is_ok_and(|value| {
            read_finding(value, self.advice_engine.as_ref()).is_ok_and(|canonical| canonical == self.finding)
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DerivedDiagnosis {
    pub description: DerivedDiagnosisDescription,
    pub incidents: Vec<DerivedIncident>,
    pub findings: Vec<DerivedFinding>,
    pub changes: Vec<DerivedChange>,
}
impl DerivedDiagnosis {
    /// The normal capture writer gets one closed family conversion, never arbitrary JSON or native facts.
    pub fn into_records(self) -> impl Iterator<Item = TelemetryRecord> {
        self.incidents
            .into_iter()
            .map(|row| TelemetryRecord::DerivedIncident(Box::new(row)))
            .chain(self.findings.into_iter().map(|row| TelemetryRecord::DerivedFinding(Box::new(row))))
            .chain(self.changes.into_iter().map(|row| TelemetryRecord::DerivedChange(Box::new(row))))
    }
}
