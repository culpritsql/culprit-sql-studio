//! Check the retained question against a request or completed source. Authentication belongs to the caller.
use super::{
    CollectionDescription, CollectionRequest, CollectionTarget, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, Result, invalid,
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
        Ok(Self { intent_key: intent.digest()?, intent: intent.clone() })
    }

    /// Check the exact native accounting encoding before lending an intent to any reader.
    /// The caller still authenticates the parent and cost artifacts independently.
    pub fn checked_intent(&self) -> Result<&DiagnosticInvestigationIntent> {
        if self.intent.digest()? != self.intent_key {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(&self.intent)
    }

    pub fn matches_intent(&self, focus: &DiagnosticFocus, intent: &DiagnosticInvestigationIntent) -> bool {
        &intent.focus == focus
            && intent.digest().is_ok_and(|digest| digest == self.intent_key)
            && self.checked_intent().is_ok()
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
    ) -> Result<DiagnosticInvestigationIntent> {
        request.validate()?;
        let intent = self.checked_intent()?;
        if *intent.qualification.budget() != request.budget
            || intent.subject() != request.subject
            || intent.selection()? != request.selection
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(intent.clone())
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
