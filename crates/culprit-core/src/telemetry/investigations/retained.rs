//! Check the retained question against a request or completed source. Authentication belongs to the caller.
use super::{
    CollectionDescription, CollectionRequest, CollectionTarget, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, Result, invalid, valid_digest,
};
use culprit_model::{error_detail::DeliveryProblem, locate_error};

impl culprit_protocol::ManifestInvestigation<CollectionRequest, CollectionDescription>
    for DiagnosticInvestigationLineage
{
    type Intent = DiagnosticInvestigationIntent;

    fn intent(&self, request: &CollectionRequest) -> Result<Self::Intent> {
        self.intent_for_request(request)
    }

    fn validate_source(source: &CollectionDescription, request: &CollectionRequest) -> Result<()> {
        source.matches_request(request)
    }
}

impl DiagnosticInvestigationLineage {
    pub fn from_intent(intent: &DiagnosticInvestigationIntent) -> Result<Self> {
        Ok(Self {
            intent_key: intent.key()?,
            focus: intent.focus.clone(),
            episode_id: intent.episode_id.clone(),
            episode_revision: intent.episode_revision.clone(),
            recipe_id: intent.recipe_id.clone(),
            recipe_version: intent.recipe_version,
            budget: intent.budget.clone(),
            qualification: intent.qualification.clone(),
            execution: intent.execution.clone(),
        })
    }

    /// Reconstruct the exact retired intent using only the request's original question and this provenance.
    /// Parent/cost artifact authentication and selected-source authority remain separate caller-owned checks.
    pub fn reconstruct(&self, focus: &DiagnosticFocus) -> Result<DiagnosticInvestigationIntent> {
        if !valid_digest(&self.intent_key) || *focus != self.focus {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let intent = DiagnosticInvestigationIntent {
            episode_id: self.episode_id.clone(),
            episode_revision: self.episode_revision.clone(),
            recipe_id: self.recipe_id.clone(),
            recipe_version: self.recipe_version,
            focus: focus.clone(),
            budget: self.budget.clone(),
            qualification: self.qualification.clone(),
            execution: self.execution.clone(),
        };
        if intent.key()? != self.intent_key {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// Match immutable provenance, including the exact native accounting encoding, to the original question.
    pub fn matches_intent(&self, focus: &DiagnosticFocus, intent: &DiagnosticInvestigationIntent) -> bool {
        intent.key().is_ok_and(|expected| self.intent_key == expected && self.reconstruct(focus).is_ok())
    }

    /// The source authenticates its actual result scope separately. A capture-level native header cannot
    /// reconstruct or replace the exact original incident participant retained by this owner.
    pub fn intent_for_source(&self, source: &CollectionDescription) -> Result<DiagnosticInvestigationIntent> {
        let intent = self.reconstruct(&self.focus)?;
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
    ) -> Result<DiagnosticInvestigationIntent> {
        request.validate()?;
        let intent = self.reconstruct(&self.focus)?;
        if intent.budget != request.budget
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
        let intent = self.reconstruct(&self.focus).map_err(|_| {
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
