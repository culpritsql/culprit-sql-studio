use super::{
    BTreeSet, DIAGNOSTICS_SOURCE, DerivedCaller, DerivedDiagnosis, DerivedFinding, DerivedIncident,
    DerivedIncidentQuery, DerivedQueryIdentity, Result, invalid, label, utc,
};
use culprit_model::{
    derived_diagnosis::{DerivedCausalRoleKind, DerivedDiagnosisCounts},
    identity::{NativeIdentity, SharedResourceKind},
    plan::ActivityClient,
    time::ObservationBounds,
    valid_digest,
};
use culprit_protocol::synthesis_output_budget::incident_queries::{attribution, valid_saved_details};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef, NativeRecordIdentity,
    derived_diagnosis::{
        DerivedCause, DerivedDiagnosisDescription, DerivedQuery,
        validation::{
            valid_context, valid_history_statement, valid_prose, valid_receipts, valid_sql_payload, within_record_limit,
        },
    },
};

impl DerivedCaller {
    pub fn is_valid(&self) -> bool {
        self.evidence.is_valid()
            && matches!(
                &self.evidence.native_key,
                NativeRecordIdentity::Activity(_) | NativeRecordIdentity::Operational { .. }
            )
            && (self.client.is_some() || self.session_context.is_some())
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
    }
}
impl DerivedIncidentQuery {
    pub fn is_valid(&self) -> bool {
        !self.evidence.is_empty()
            && valid_receipts(&self.evidence)
            && valid_sql_payload(&self.sql)
            && self.valid_causal_role()
            && self.caller.as_ref().is_none_or(DerivedCaller::is_valid)
            && self.identity.as_ref().is_none_or(|identity| match identity {
                DerivedQueryIdentity::Activity { actor, statement } => {
                    actor.is_valid() && statement.as_ref().is_none_or(NativeIdentity::is_valid)
                }
                DerivedQueryIdentity::SharedActivity { member_id, member_kind, actor, statement, database } => {
                    valid_digest(member_id)
                        && matches!(member_kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                        && actor.is_valid()
                        && actor.request.is_some()
                        && statement.as_ref().is_none_or(NativeIdentity::is_valid)
                        && database.as_deref().is_none_or(|value| value.len() <= 512)
                }
                DerivedQueryIdentity::QueryHistory { query, plan } => {
                    query.is_valid()
                        && plan.as_ref().is_none_or(|plan| plan.is_valid() && plan.query == *query)
                        && self.caller.is_none()
                        && valid_history_statement(&self.sql, &self.evidence)
                }
                DerivedQueryIdentity::StatementCounters(query) => {
                    query.is_valid() && self.caller.is_none() && self.causal_role.is_none()
                        && query.statement_counter_key().is_ok_and(|key| self.evidence.iter().any(|reference|
                            matches!(&reference.native_key,NativeRecordIdentity::Operational {key: native,..} if native==&key)))
                }
                DerivedQueryIdentity::CachedStatement(context) => context.is_valid(),
                DerivedQueryIdentity::NativeWaitOwner(owner) => owner.is_valid() && owner.is_blocker(),
            })
    }
    fn valid_causal_role(&self) -> bool {
        let Some(role) = &self.causal_role else { return true };
        if !valid_prose(role.explanation.text()) {
            return false;
        }
        match (&role.kind, &self.identity) {
            // This role owns the current pending request, unlike the SQL which acquired an existing lock.
            (
                DerivedCausalRoleKind::NativePendingRelationLockGatekeeper,
                Some(DerivedQueryIdentity::Activity { actor, statement }),
            ) => {
                actor.request.is_some()
                    && (!self.sql.is_available() || statement.is_some())
                    && self
                        .evidence
                        .iter()
                        .any(|reference| reference.native_key == NativeRecordIdentity::Activity(actor.clone()))
            }
            (
                DerivedCausalRoleKind::NativeBlockingOwner | DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
                Some(DerivedQueryIdentity::NativeWaitOwner(owner)),
            ) => {
                !self.sql.is_available()
                    && match owner {
                        ActivityWaitOwner::Session { generation, .. } => generation.is_some(),
                        ActivityWaitOwner::Transaction { native_id, .. } => native_id != "0",
                        ActivityWaitOwner::Unknown { .. } => false,
                    }
            }
            (
                DerivedCausalRoleKind::NativeReportedTaskHolder
                | DerivedCausalRoleKind::AdmissionReservationContributor,
                Some(DerivedQueryIdentity::Activity { actor, statement: None }),
            ) => !self.sql.is_available() && actor.request.is_some(),
            (
                DerivedCausalRoleKind::AssignedWorkerContributor,
                Some(DerivedQueryIdentity::SharedActivity { actor, statement: None, .. }),
            ) => !self.sql.is_available() && actor.request.is_some(),
            _ => false,
        }
    }

    fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.evidence.iter().all(|reference| description.contains_capture_for(reference))
            && self.caller.as_ref().is_none_or(|caller| description.contains_capture_for(&caller.evidence))
    }
}
impl DerivedIncident {
    pub fn key(&self) -> String {
        self.entry.revision_id.clone()
    }
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, self.database.as_ref(), &self.display)
            && self.entry.matches_revision(&self.revision_reference, DIAGNOSTICS_SOURCE)
            && valid_prose(&self.victim_summary)
            && valid_prose(&self.developer_action)
            && valid_prose(&self.verification)
            && self.mechanism.as_deref().is_none_or(valid_prose)
            && self.has_recorded_wording()
            && valid_saved_details(&self.affected_queries, &self.culprit_queries, &self.candidate_queries)
            && self.attribution_status == attribution(&self.culprit_queries, &self.candidate_queries)
            && self.caller.as_ref().is_none_or(DerivedCaller::is_valid)
            && self.original_interval.as_ref().is_none_or(|interval| {
                label(&interval.native_id)
                    && utc(&interval.from)
                    && utc(&interval.until)
                    && ObservationBounds::new(&interval.from, &interval.until).is_some()
            })
            && within_record_limit(self)
    }
    pub fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        self.is_valid()
            && self.analysis_id == description.analysis_id
            && self.display == description.display
            && description.contains_capture_for(&self.revision_reference)
            && self
                .affected_queries
                .iter()
                .chain(&self.culprit_queries)
                .chain(&self.candidate_queries)
                .all(|query| query.fits_description(description))
            && self.caller.as_ref().is_none_or(|caller| description.contains_capture_for(&caller.evidence))
    }
}
impl DerivedFinding {
    /// The one structural roster; each consumer still authenticates the exact original row independently.
    pub fn referenced_evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs
            .iter()
            .chain(self.query.iter().map(|query| &query.reference))
            .chain(self.cause.iter().flat_map(|cause| cause.evidence.iter()))
    }
    pub fn key(&self) -> String {
        self.finding.id.to_string()
    }
    pub fn is_valid(&self) -> bool {
        valid_context(&self.analysis_id, self.database.as_ref(), &self.display)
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
impl DerivedDiagnosis {
    pub fn validate(&self) -> Result<()> {
        let counts = DerivedDiagnosisCounts {
            incidents: self.incidents.len().try_into().map_err(|_| invalid())?,
            findings: self.findings.len().try_into().map_err(|_| invalid())?,
            changes: self.changes.len().try_into().map_err(|_| invalid())?,
        };
        let mut keys = BTreeSet::new();
        if !self.description.is_valid()
            || counts != self.description.counts
            || !self.incidents.iter().all(|row| row.fits_description(&self.description) && keys.insert((0, row.key())))
            || !self.findings.iter().all(|row| row.fits_description(&self.description) && keys.insert((1, row.key())))
            || !self.changes.iter().all(|row| row.fits_description(&self.description) && keys.insert((2, row.key())))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
