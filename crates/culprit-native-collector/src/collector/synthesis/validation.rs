//! The existing canonical worker authenticates inputs; this binds every emitted row reference to those inputs.

use super::*;
use culprit_model::EngineRefusal;
use culprit_model::{ComponentVersion, error_detail::DeliveryProblem};
use culprit_model::{EngineId, OriginalDigest, Roster, locate_error};
use culprit_protocol::DiagnosticEvidenceRef;
use std::collections::{BTreeMap, BTreeSet};

/// The rows by their proof, so a reference to an exchanged row isn't one of them.
pub(crate) struct AuthenticatedRows(BTreeMap<OriginalDigest, EngineId>);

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
        self.0.get(&reference.proof()?).cloned().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    /// The analysis read the row itself, or the collector had kept it for the analysis.
    fn require(&self, reference: &DiagnosticEvidenceRef, kept: &BTreeSet<OriginalDigest>) -> Result<()> {
        let row = reference.proof()?;
        if self.0.contains_key(&row) || kept.contains(&row) {
            return Ok(());
        }
        Err(locate_error!(DeliveryProblem::Integrity.error(), "synthesis.evidence.never_kept"))
    }

    pub(crate) fn admit_diagnosis(&self, diagnosis: &DerivedDiagnosis, roster: &Roster) -> Result<()> {
        let DerivedDiagnosis { description, incidents, findings, changes } = diagnosis;
        let mut bound = Vec::with_capacity(incidents.len());
        for incident in incidents {
            let owner = self.owner(&incident.revision_reference)?;
            // Whoever reads the saved incident has only its own word for the engine. The references are opaque, so what
            // they were read from has to confirm it.
            if incident.engine != owner {
                return Err(EngineRefusal::InvalidSource.into());
            }
            bound.push(IncidentWithOwner { owner, incident });
        }
        roster.admit_value(&(description, bound, findings, changes))?;
        Ok(())
    }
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
            || description.display != *self.display()
            || self.derived_context_issues().iter().any(|issue| !description.context_issues.contains(issue))
            || !description.input_read_complete
            || description.inputs.len() != self.captures().count()
            // Assessments use indexes into this exact primary-first input order.
            || description.inputs.iter().zip(self.captures()).any(|(input,capture)| {
                &input.capture != capture.original()
                    || input.catalog.as_ref().is_some_and(|catalog| {
                        catalog.observed_from != capture.collected_from()
                            || catalog.observed_until != capture.collected_until()
                    })
            })
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let mut authenticated_rows = BTreeMap::new();
        for capture in self.captures() {
            for reference in capture.row_references() {
                authenticated_rows.insert(reference?.proof()?, capture.source().target.engine());
            }
        }
        let rows = AuthenticatedRows(authenticated_rows);
        let kept = self.kept_rows()?;
        for incident in &diagnosis.incidents {
            let earlier = self.earlier_answer(incident)?;
            for reference in incident.referenced_evidence() {
                let is_known =
                    || earlier.is_some_and(|answer| answer.referenced_evidence().any(|row| row == reference));
                if !is_known() {
                    rows.require(reference, &kept)?;
                }
            }
        }
        for reference in diagnosis.findings.iter().flat_map(DerivedFinding::referenced_evidence) {
            rows.require(reference, &kept)?;
        }
        for reference in diagnosis.changes.iter().flat_map(DerivedChange::referenced_evidence) {
            rows.owner(reference)?;
        }
        Ok(rows)
    }

    /// Rows that the collector saw earlier and kept something of. Of the short waits, that is what a poll said about
    /// everybody who took part, and of another incident everything that its last answer rests on.
    fn kept_rows(&self) -> Result<BTreeSet<OriginalDigest>> {
        let waits = self.seen_waits.iter().flat_map(|page| &page.kept);
        let of_waits = waits.flat_map(|wait| wait.taken.evidence());
        let of_others = self.earlier_answers.others.iter().flat_map(|other| other.case.participants.evidence());
        of_waits.chain(of_others).map(DiagnosticEvidenceRef::proof).collect()
    }

    /// The answer that this one took something over from. Its rows were authenticated before it was saved, so it has to be
    /// the saved one, of the same incident and the same engine.
    fn earlier_answer(&self, incident: &DerivedIncident) -> Result<Option<&DerivedIncident>> {
        let Some(named) = &incident.earlier else { return Ok(None) };
        let is_named = |answer: &&DerivedIncident| {
            answer.analysis_id == named.analysis_id
                && answer.entry.revision_id == named.revision_id
                && answer.entry.episode_id == incident.entry.episode_id
                && answer.engine == incident.engine
        };
        let found = self.earlier_answers.kept.iter().find(is_named);
        found.map(Some).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }
}
