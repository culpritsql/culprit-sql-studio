//! What an incident took over from its answer before this one. The collector keeps an original only until it is delivered,
//! and an incident can go on for much longer.
use super::{DerivedDiagnosisDescription, DerivedIncident};
use crate::DiagnosticCaptureRef;
use culprit_model::valid_digest;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedEarlierAnswer {
    pub analysis_id: String,
    pub revision_id: String,
    /// The originals that this analysis couldn't read any more. The earlier one read them, or took them over itself.
    pub captures: Vec<DiagnosticCaptureRef>,
}

impl DerivedEarlierAnswer {
    fn is_valid(&self) -> bool {
        valid_digest(&self.analysis_id)
            && valid_digest(&self.revision_id)
            && !self.captures.is_empty()
            && self.captures.iter().all(DiagnosticCaptureRef::is_valid)
    }
}

impl DerivedIncident {
    /// Says which answer a part of the evidence comes from, if this analysis couldn't read all of it itself.
    pub fn take_over_from(&mut self, earlier: &DerivedIncident, description: &DerivedDiagnosisDescription) {
        let mut captures = Vec::new();
        for capture in self.captures() {
            if !description.contains_capture(&capture) && !captures.contains(&capture) {
                captures.push(capture);
            }
        }
        self.earlier = (!captures.is_empty()).then(|| DerivedEarlierAnswer {
            analysis_id: earlier.analysis_id.clone(),
            revision_id: earlier.entry.revision_id.clone(),
            captures,
        });
    }

    /// Everything it rests on was read by this analysis, or by the earlier one that it names.
    pub(super) fn names_its_evidence(&self, description: &DerivedDiagnosisDescription) -> bool {
        let earlier = self.earlier.as_ref();
        earlier.is_none_or(|earlier| earlier.is_valid() && earlier.analysis_id != self.analysis_id)
            && description.contains_capture_for(&self.revision_reference)
            && self.captures().all(|capture| {
                description.contains_capture(&capture)
                    || earlier.is_some_and(|earlier| earlier.captures.contains(&capture))
            })
    }

    /// Where everybody who is named was seen, and where a statement was looked for.
    pub fn captures(&self) -> impl Iterator<Item = DiagnosticCaptureRef> {
        let participants = &self.case.participants;
        let whole = participants.searched().chain(participants.earlier_reads());
        participants.evidence().map(|reference| reference.capture_ref()).chain(whole.cloned())
    }
}
