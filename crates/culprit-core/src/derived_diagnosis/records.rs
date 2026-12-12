use super::{
    ActivityClient, ActivityKey, ActivityObservation, ActivitySessionContext, ActivityWaitOwner,
    CachedStatementContext, ChangeEvent, DefinitionPayload, DerivedAttributionStatus, DerivedCausalRole, DerivedCause,
    DerivedDiagnosisDescription, DerivedDisplayContext, DerivedGuidance, DerivedQuery, Deserialize,
    DiagnosticEvidenceRef, Finding, IncidentDatabaseSelector, IncidentHistoryEntry, NativeIdentity, NativePlanIdentity,
    NativeQueryIdentity, NativeRecordIdentity, Result, Serialize, SharedResourceKind, TS, TelemetryInterval,
    TelemetryRecord, invalid,
};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    /// Catalog messages whose render is the prose above. Absent on older rows; skipped when empty.
    #[serde(default, skip_serializing_if = "DerivedIncidentMessages::is_empty")]
    pub messages: DerivedIncidentMessages,
}

/// Recorded catalog messages for incident prose. Redaction masks arguments by kind, then the prose is re-rendered.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DerivedIncidentMessages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub victim_summary: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mechanism: Option<crate::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub developer_action: Option<crate::i18n::Message>,
    /// Empty when no reason is recorded, otherwise one slot per incident reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Option<crate::i18n::Message>>,
}

impl DerivedIncidentMessages {
    pub fn is_empty(&self) -> bool {
        self.victim_summary.is_none()
            && self.mechanism.is_none()
            && self.developer_action.is_none()
            && self.reasons.is_empty()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DerivedFinding {
    pub analysis_id: String,
    pub database: Option<IncidentDatabaseSelector>,
    pub display: DerivedDisplayContext,
    pub finding: Finding,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    /// Redacted SQL of a separately established original query, never a query inferred from a label.
    pub query: Option<DerivedQuery>,
    pub cause: Option<DerivedCause>,
    /// Stored fixes are historical guidance. They never authorize execution against current catalog state.
    pub guidance: DerivedGuidance,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[derive(crate::EngineOwners)]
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
            Some(database) => crate::t!("view.synthesis.shared_database", database = database),
            None => crate::t!("view.synthesis.shared_database_unknown"),
        })
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DerivedCaller {
    pub client: Option<ActivityClient>,
    pub session_context: Option<Box<ActivitySessionContext>>,
    pub evidence: DiagnosticEvidenceRef,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
