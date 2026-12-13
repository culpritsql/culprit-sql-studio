//! The local association lives in the same authenticated manifest as the artifact list.
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRequest};
use culprit_model::{Result, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, OutboxCaptureState, collector_outbox::CaptureReadDomain};

use super::{problem, repository::Capture};
use culprit_collector::capture_binding::CaptureBinding;
use culprit_model::error_detail::OutboxProblem;

pub(crate) use culprit_collector::capture_binding::{ManifestRead, SavedBindingSeal, sealed_manifest_value};

#[cfg(test)]
pub(super) use culprit_collector::capture_binding::ManifestWithBinding;

pub(crate) fn for_capture(capture: &Capture) -> Option<SavedBindingSeal> {
    capture.binding.as_ref().map(|route| SavedBindingSeal::new(capture.identity.clone(), route.clone()))
}

pub(super) fn require_matches(binding: Option<&SavedBindingSeal>, capture: &Capture) -> Result<()> {
    if binding != for_capture(capture).as_ref() {
        return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.saved_binding_matches"));
    }
    Ok(())
}

pub(super) fn prerequisites(request: &CollectionRequest) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    BuiltinCaptureFiles::visit_capture_prerequisites(request, &mut |capture| {
        ids.insert(capture.observation_id.clone());
    });
    ids
}

impl super::CaptureStore {
    pub(crate) fn inherited_binding(
        &self,
        observations: impl IntoIterator<Item = String>,
    ) -> Result<Option<CaptureBinding>> {
        let observations = observations.into_iter().collect::<std::collections::BTreeSet<_>>();
        let mut bindings = observations.iter().map(|observation| self.authenticated_binding(observation));
        let Some(first) = bindings.next() else { return Ok(None) };
        let mut inherited = first?;
        for binding in bindings {
            inherited = intersection(inherited, binding?);
        }
        Ok(inherited)
    }

    pub(crate) fn require_parent_owner(&self, observation: &str, saved_id: &str) -> Result<()> {
        if !self.authenticated_binding(observation)?.is_some_and(|binding| binding.id == saved_id) {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        Ok(())
    }

    pub(crate) fn require_exact_parent(&self, reference: &DiagnosticCaptureRef, saved_id: &str) -> Result<()> {
        let capture = self.journal.capture(&reference.capture.observation_id)?;
        if capture.identity != reference.capture
            || capture.binding.as_ref().is_none_or(|binding| binding.id != saved_id)
            || self.journal.manifest_seal(&reference.capture.observation_id)?.is_none()
        {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        let manifest = super::attempts::read_manifest(&self.root, &self.journal, &capture)?
            .filter(|manifest| manifest.sealed && manifest.sha256 == reference.manifest_sha256)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        let source = manifest.manifest.description.ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        if source.captured_range()?.scope_id != reference.source_scope_id {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
    }

    fn authenticated_binding(&self, observation: &str) -> Result<Option<CaptureBinding>> {
        let capture = match self.journal.capture(observation) {
            Ok(capture) => capture,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // A missing binding adds no authority, so there is no seal to authenticate for inheritance.
        if capture.binding.is_none()
            || capture.state == OutboxCaptureState::Evicting
            || self.journal.manifest_seal(observation)?.is_none()
        {
            return Ok(None);
        }
        let manifest = super::attempts::read_manifest(&self.root, &self.journal, &capture)?;
        Ok(manifest.filter(|manifest| manifest.sealed).and(capture.binding))
    }
}

pub(super) fn intersection(left: Option<CaptureBinding>, right: Option<CaptureBinding>) -> Option<CaptureBinding> {
    let (mut left, right) = (left?, right?);
    if left.id != right.id {
        return None;
    }
    if left.generation != right.generation {
        left.generation = None;
    }
    Some(left)
}
