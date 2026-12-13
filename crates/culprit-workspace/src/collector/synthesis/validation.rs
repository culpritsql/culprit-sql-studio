//! The existing canonical worker authenticates inputs; this binds every emitted row reference to those inputs.

use super::*;
use culprit_model::EngineRefusal;
use culprit_model::{ComponentVersion, error_detail::DeliveryProblem};
use culprit_model::{EngineId, Roster, locate_error};
use culprit_protocol::DiagnosticEvidenceRef;
use std::collections::BTreeMap;

pub(crate) struct AuthenticatedRows(BTreeMap<String, EngineId>);

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, owner = Self::enclosing_owner)]
struct IncidentWithOwner<'a> {
    owner: EngineId,
    incident: &'a DerivedIncident,
}

impl IncidentWithOwner<'_> {
    fn enclosing_owner(&self) -> Option<EngineId> {
        Some(self.owner.clone())
    }
}

impl AuthenticatedRows {
    fn owner(&self, reference: &DiagnosticEvidenceRef) -> Result<EngineId> {
        self.0.get(&reference.key()?).cloned().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub(crate) fn admit_diagnosis(&self, diagnosis: &DerivedDiagnosis, roster: &Roster) -> Result<()> {
        let DerivedDiagnosis { description, incidents, findings, changes } = diagnosis;
        let mut bound = Vec::with_capacity(incidents.len());
        for incident in incidents {
            let owner = self.owner(&incident.revision_reference)?;
            // A contextual caller speaks the revision's native format only if its own evidence
            // was captured under that owner. The opaque references cannot establish this alone.
            for caller in incident_callers(incident) {
                if caller.session_context.as_deref().is_some_and(|context| context.native.is_some())
                    && self.owner(&caller.evidence)? != owner
                {
                    return Err(EngineRefusal::InvalidSource.into());
                }
            }
            bound.push(IncidentWithOwner { owner, incident });
        }
        roster.admit_value(&(description, bound, findings, changes))?;
        Ok(())
    }
}

fn incident_queries(incident: &DerivedIncident) -> impl Iterator<Item = &DerivedIncidentQuery> {
    incident.affected_queries.iter().chain(&incident.culprit_queries).chain(&incident.candidate_queries)
}

fn incident_callers(incident: &DerivedIncident) -> impl Iterator<Item = &DerivedCaller> {
    incident_queries(incident).filter_map(|query| query.caller.as_ref()).chain(incident.caller.as_ref())
}

impl SynthesisInput {
    pub(crate) fn validate_diagnosis(
        &self,
        diagnosis: &DerivedDiagnosis,
        analyzer: &ComponentVersion,
    ) -> Result<AuthenticatedRows> {
        diagnosis.validate()?;
        let description = &diagnosis.description;
        if description.analyzer != *analyzer
            || description.recorded_at != self.recorded_at
            || self.derived_context_issues().iter().any(|issue| !description.context_issues.contains(issue))
            || !description.input_read_complete
            || description.inputs.len() != self.captures().count()
            || description.inputs.iter().any(|input| {
                !self.captures().any(|capture| capture.original() == &input.capture)
                    || input.catalog.as_ref().is_some_and(|catalog| {
                        self.captures().find(|capture| capture.original() == &input.capture).is_none_or(|capture| {
                            catalog.observed_from != capture.collected_from()
                                || catalog.observed_until != capture.collected_until()
                        })
                    })
            })
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let mut authenticated_rows = BTreeMap::new();
        for capture in self.captures() {
            for reference in capture.row_references() {
                authenticated_rows.insert(reference?.key()?, capture.source().target.engine());
            }
        }
        let rows = AuthenticatedRows(authenticated_rows);
        let selected = |reference: &DiagnosticEvidenceRef| rows.owner(reference).map(|_| ());
        for incident in &diagnosis.incidents {
            selected(&incident.revision_reference)?;
            for query in incident_queries(incident) {
                for reference in &query.evidence {
                    selected(reference)?;
                }
            }
            for caller in incident_callers(incident) {
                selected(&caller.evidence)?;
            }
        }
        for finding in &diagnosis.findings {
            for reference in finding.inputs.iter().chain(finding.cause.iter().flat_map(|cause| &cause.evidence)) {
                selected(reference)?;
            }
            if let Some(query) = &finding.query {
                selected(&query.reference)?;
            }
        }
        for change in &diagnosis.changes {
            for reference in &change.inputs {
                selected(reference)?;
            }
        }
        Ok(rows)
    }
}
