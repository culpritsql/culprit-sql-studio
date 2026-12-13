use super::{
    ActivityObservation, ActivitySessionContext, ChangeEvent, Deserialize, Finding, IncidentHistoryEntry, Result,
    Serialize, TS, TelemetryRecord, invalid,
};
use culprit_model::{
    ActivityKey,
    derived_diagnosis::{DerivedAttributionStatus, DerivedCausalRole, DerivedDisplayContext, DerivedGuidance},
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceKind},
    plan::{ActivityClient, DefinitionPayload},
    time::TelemetryInterval,
};
use culprit_mssql::plan_cache::runtime::CachedStatementContext;
use culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages;
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity,
    derived_diagnosis::{DerivedCause, DerivedDiagnosisDescription, DerivedQuery},
};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, try_from = "DerivedIncidentWire")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct DerivedIncident {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub entry: IncidentHistoryEntry,
    pub original_interval: Option<TelemetryInterval>,
    pub revision_reference: DiagnosticEvidenceRef,
    pub victim_summary: String,
    pub affected_queries: Vec<DerivedIncidentQuery>,
    pub culprit_queries: Vec<DerivedIncidentQuery>,
    pub candidate_queries: Vec<DerivedIncidentQuery>,
    pub attribution_status: DerivedAttributionStatus,
    pub mechanism: Option<String>,
    pub developer_action: String,
    pub verification: String,
    pub caller: Option<DerivedCaller>,
    /// Every saved sentence is the rendering of a typed recipe, checked before replay.
    pub messages: DerivedIncidentMessages,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedIncidentWire {
    analysis_id: String,
    database: Option<IncidentDatabaseSelector>,
    display: DerivedDisplayContext,
    entry: IncidentHistoryEntry,
    original_interval: Option<TelemetryInterval>,
    revision_reference: DiagnosticEvidenceRef,
    victim_summary: String,
    affected_queries: Vec<DerivedIncidentQuery>,
    culprit_queries: Vec<DerivedIncidentQuery>,
    candidate_queries: Vec<DerivedIncidentQuery>,
    attribution_status: DerivedAttributionStatus,
    mechanism: Option<String>,
    developer_action: String,
    verification: String,
    caller: Option<DerivedCaller>,
    messages: DerivedIncidentMessages,
}

impl TryFrom<DerivedIncidentWire> for DerivedIncident {
    type Error = culprit_model::error::Error;
    fn try_from(wire: DerivedIncidentWire) -> Result<Self> {
        let row = Self {
            analysis_id: wire.analysis_id,
            database: wire.database,
            display: wire.display,
            entry: wire.entry,
            original_interval: wire.original_interval,
            revision_reference: wire.revision_reference,
            victim_summary: wire.victim_summary,
            affected_queries: wire.affected_queries,
            culprit_queries: wire.culprit_queries,
            candidate_queries: wire.candidate_queries,
            attribution_status: wire.attribution_status,
            mechanism: wire.mechanism,
            developer_action: wire.developer_action,
            verification: wire.verification,
            caller: wire.caller,
            messages: wire.messages,
        };
        row.has_recorded_wording().then_some(row).ok_or_else(invalid)
    }
}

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
#[derive(culprit_model::EngineOwners)]
pub struct DerivedChange {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub change: ChangeEvent,
    pub inputs: Vec<DiagnosticEvidenceRef>,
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum DerivedQueryIdentity {
    Activity {
        actor: ActivityKey,
        statement: Option<NativeIdentity>,
    },
    /// Exact shared native member, not the incident database's query population. The optional database is
    /// a DB-reported display label only; it grants neither incarnation nor business ownership.
    SharedActivity {
        /// Exact original SharedResourceIdentity::telemetry_id(); an opaque locator, never native authority.
        member_id: String,
        member_kind: SharedResourceKind,
        actor: ActivityKey,
        statement: Option<NativeIdentity>,
        database: Option<String>,
    },
    QueryHistory {
        query: NativeQueryIdentity,
        plan: Option<NativePlanIdentity>,
    },
    /// An observed statement family identified by its native cumulative-counter row.
    StatementCounters(NativeQueryIdentity),
    CachedStatement(CachedStatementContext),
    /// Point-native owner of a recorded wait; this is not a query identity or historical continuity.
    NativeWaitOwner(ActivityWaitOwner),
}
impl DerivedQueryIdentity {
    pub fn shared_scope_label(&self) -> Option<String> {
        let Self::SharedActivity { database, .. } = self else { return None };
        Some(match database {
            Some(database) => culprit_model::t!("view.synthesis.shared_database", database = database),
            None => culprit_model::t!("view.synthesis.shared_database_unknown"),
        })
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct DerivedCaller {
    pub client: Option<ActivityClient>,
    pub session_context: Option<Box<ActivitySessionContext>>,
    pub evidence: DiagnosticEvidenceRef,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct DerivedIncidentQuery {
    #[serde(deserialize_with = "required_causal_role")]
    pub causal_role: Option<DerivedCausalRole>,
    pub identity: Option<DerivedQueryIdentity>,
    pub sql: DefinitionPayload,
    pub caller: Option<DerivedCaller>,
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

impl DerivedCaller {
    /// Read the SQL Agent step reported in the captured client label, when present.
    pub fn reported_agent_step(&self) -> Option<culprit_mssql::agent_jobs::ReportedMssqlAgentStep> {
        self.client.as_ref().and_then(culprit_mssql::agent_jobs::ReportedMssqlAgentStep::from_client)
    }

    /// Copy DB-reported client/session claims from this exact original actor. This is not application identity.
    /// The verified input owner separately authenticates the body and row receipt.
    pub fn from_activity(observation: &ActivityObservation, reference: &DiagnosticEvidenceRef) -> Result<Option<Self>> {
        if !observation.is_valid()
            || !reference.is_valid()
            || reference.native_key != NativeRecordIdentity::Activity(observation.key.clone())
        {
            return Err(invalid());
        }
        if observation.client.is_none() && observation.session_context.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            client: observation.client.clone(),
            session_context: observation.session_context.clone(),
            evidence: reference.clone(),
        }))
    }
}

fn required_causal_role<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<Option<DerivedCausalRole>, D::Error> {
    Option::<DerivedCausalRole>::deserialize(reader)
}
