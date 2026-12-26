//! Check the retained question against a request or completed source. Authentication belongs to the caller.
use super::{
    CollectionDescription, CollectionRequest, CollectionTarget, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, Result, invalid,
};
use crate::telemetry::RecipeExecutionAdmission;
use culprit_model::{Digest, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{DiagnosticEvidenceRef, EpisodeRevision, SavedInvestigation};
use serde::{Deserialize, Serialize};

impl culprit_protocol::ManifestInvestigation<CollectionRequest, CollectionDescription>
    for DiagnosticInvestigationLineage
{
    type Intent = DiagnosticInvestigationIntent;

    fn intent(&self, request: &CollectionRequest) -> Result<&Self::Intent> {
        self.intent_for_request(request)
    }

    fn validate_source(source: &CollectionDescription, request: &CollectionRequest) -> Result<()> {
        source.matches_request(request)
    }
}

/// An investigation in the file of its capture.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedLineage {
    intent_key: Digest,
    intent: SavedIntent,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedIntent {
    episode_id: String,
    episode_revision: EpisodeRevision,
    focus: SavedFocus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_owner: Option<Box<DiagnosticEvidenceRef>>,
    qualification: RecipeExecutionAdmission,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SavedFocus {
    /// The request beside it asks exactly this. The key of the investigation covers it all the same.
    AsRequested,
    /// The request says less, such as only the capture that the question is about.
    Stated(Box<DiagnosticFocus>),
}

impl SavedInvestigation<CollectionRequest> for DiagnosticInvestigationLineage {
    type Saved = SavedLineage;

    fn save(&self, request: &CollectionRequest) -> SavedLineage {
        let Self { intent_key, intent } = self;
        let DiagnosticInvestigationIntent { episode_id, episode_revision, focus, shared_owner, qualification } = intent;
        let is_requested = DiagnosticFocus::from_selection(&request.selection).as_ref() == Some(focus);
        SavedLineage {
            intent_key: intent_key.clone(),
            intent: SavedIntent {
                episode_id: episode_id.clone(),
                episode_revision: *episode_revision,
                focus: if is_requested { SavedFocus::AsRequested } else { SavedFocus::Stated(Box::new(focus.clone())) },
                shared_owner: shared_owner.clone(),
                qualification: qualification.clone(),
            },
        }
    }

    fn restore(saved: SavedLineage, request: &CollectionRequest) -> Result<Self> {
        let SavedLineage { intent_key, intent } = saved;
        let SavedIntent { episode_id, episode_revision, focus, shared_owner, qualification } = intent;
        let focus = match focus {
            SavedFocus::AsRequested => DiagnosticFocus::from_selection(&request.selection)
                .ok_or_else(|| locate_error!(invalid(), "collection.manifest.requested_focus"))?,
            SavedFocus::Stated(focus) => *focus,
        };
        let intent = DiagnosticInvestigationIntent { episode_id, episode_revision, focus, shared_owner, qualification };
        Ok(Self { intent_key, intent })
    }
}

impl DiagnosticInvestigationLineage {
    pub fn from_intent(intent: &DiagnosticInvestigationIntent) -> Result<Self> {
        Ok(Self { intent_key: intent.id()?, intent: intent.clone() })
    }

    /// Check the exact native accounting encoding before lending an intent to any reader.
    /// The caller still authenticates the parent and cost artifacts independently.
    pub fn checked_intent(&self) -> Result<&DiagnosticInvestigationIntent> {
        if self.intent.id()? != self.intent_key {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(&self.intent)
    }

    /// It is this question, with the same rows behind it and measured by the same receipt. The key alone would only say
    /// that both have the same name.
    pub fn is_of(&self, intent: &DiagnosticInvestigationIntent) -> bool {
        let proofs = self.checked_intent().and_then(|own| Ok((own.proof()?, intent.proof()?)));
        proofs.is_ok_and(|(own, asked)| own == asked)
    }

    pub fn matches_intent(&self, focus: &DiagnosticFocus, intent: &DiagnosticInvestigationIntent) -> bool {
        &intent.focus == focus && self.is_of(intent)
    }

    /// The source authenticates its actual result scope separately. A capture-level native header cannot
    /// reconstruct or replace the exact original incident participant retained by this owner.
    pub fn intent_for_source(&self, source: &CollectionDescription) -> Result<&DiagnosticInvestigationIntent> {
        let intent = self.checked_intent()?;
        if !intent.matches_result_source(source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// Match admitted owner metadata before any source exists. This grants no source or native authority.
    pub fn matches_request(&self, request: &CollectionRequest) -> bool {
        self.intent_for_request(request).is_ok()
    }

    pub(in crate::telemetry) fn intent_for_request(
        &self,
        request: &CollectionRequest,
    ) -> Result<&DiagnosticInvestigationIntent> {
        request.validate()?;
        let intent = self.checked_intent()?;
        if *intent.qualification.budget() != request.budget
            || intent.subject() != request.subject
            || intent.selection()? != request.selection
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// The immutable intent supplies the original budget, selection and subject. The completed
    /// source must independently agree with that request and its native execution generation.
    pub(in crate::telemetry) fn validate_retained_result(&self, source: &CollectionDescription) -> Result<()> {
        let intent = self.checked_intent().map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_intent")
        })?;
        if matches!(source.target, CollectionTarget::ConfiguredConnection(_)) {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "evidence.range_manifest.investigation_target"
            ));
        }
        intent.validate_result_source(source).map_err(|mismatch| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_binding")
                .with_diagnostic_from(&mismatch)
        })
    }
}
