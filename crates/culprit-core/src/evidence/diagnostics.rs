use crate::telemetry::{CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, SourceObservation};
use culprit_evidence::delivery::heads::DiagnosticCompletion;
use culprit_protocol::DiagnosticCaptureRef;

pub fn diagnostic_completion(source: &CollectionDescription) -> Option<DiagnosticCompletion<'_>> {
    let SourceObservation::Diagnostics(description) = &source.observation else { return None };
    Some(DiagnosticCompletion {
        controller_version: description.controller_version,
        target: source.target.clone().into(),
        parent: &description.parent,
    })
}

pub fn settled_diagnostic_parent(source: &CollectionDescription) -> Option<&DiagnosticCaptureRef> {
    let SourceObservation::Diagnostics(description) = &source.observation else { return None };
    (description.controller_version == DIAGNOSTIC_CONTROLLER_VERSION).then_some(&description.parent)
}
