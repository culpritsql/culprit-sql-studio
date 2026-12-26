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
        return Err(locate_error!(problem(OutboxProblem::OtherBinding), "outbox.receipt.saved_binding_matches"));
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

    /// Whether this saved connection recorded every original that the request is about. Only the collector's own disk
    /// proves that. An original that came back from the archive after a lost disk has no proof.
    pub(crate) fn recorded_by(&self, request: &CollectionRequest, saved_id: &str) -> Result<bool> {
        if !request.selection.requires_authenticated_parent() {
            return Ok(true);
        }
        for original in prerequisites(request) {
            if self.authenticated_binding(&original)?.is_none_or(|binding| binding.id != saved_id) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn require_recorded_by(&self, request: &CollectionRequest, saved_id: &str) -> Result<()> {
        if !self.recorded_by(request, saved_id)? {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        Ok(())
    }

    pub(crate) fn require_exact_parent(&self, reference: &DiagnosticCaptureRef, saved_id: &str) -> Result<()> {
        let owner = self
            .bound_manifest(&reference.capture.observation_id)?
            .filter(|proof| proof.binding.id == saved_id && proof.manifest.capture == reference.capture)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::MissingCapture)))?;
        owner.require_reference(reference)
    }

    fn authenticated_binding(&self, observation: &str) -> Result<Option<CaptureBinding>> {
        Ok(self.bound_manifest(observation)?.map(|proof| proof.binding))
    }

    fn bound_manifest(&self, observation: &str) -> Result<Option<BoundManifest>> {
        let capture = match self.journal.capture(observation) {
            Ok(capture) => capture,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return self.retained_manifest(observation);
            }
            Err(error) => return Err(error),
        };
        // A live capture is authoritative. A broken or unsealed local capture must never fall back to a cache.
        if capture.binding.is_none()
            || capture.state == OutboxCaptureState::Evicting
            || self.journal.manifest_seal(observation)?.is_none()
        {
            return Ok(None);
        }
        let manifest = super::attempts::read_manifest(&self.root, &self.journal, &capture)?;
        Ok(manifest.filter(|record| record.sealed).zip(capture.binding).map(|(record, binding)| BoundManifest {
            manifest: record.manifest,
            sha256: record.sha256,
            binding,
        }))
    }

    fn retained_manifest(&self, observation: &str) -> Result<Option<BoundManifest>> {
        let Some(saved) =
            self.journal.with_conn(|conn| super::records::diagnostics::saved_input_manifest(conn, observation))?
        else {
            return Ok(None);
        };
        let sha256 = culprit_model::plan::digest(&saved.bytes);
        super::repository::require_manifest_digest(Some(&saved.parent.manifest_sha256), &sha256)?;
        let envelope: ManifestRead<super::CollectionManifest> =
            serde_json::from_slice(&saved.bytes).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let binding = envelope
            .local_saved_binding
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?
            .into_route(&saved.parent.capture)?;
        let proof = BoundManifest { manifest: envelope.manifest, binding, sha256 };
        proof.require_reference(&saved.parent)?;
        Ok(Some(proof))
    }
}

struct BoundManifest {
    manifest: super::CollectionManifest,
    sha256: String,
    binding: CaptureBinding,
}

impl BoundManifest {
    fn require_reference(&self, reference: &DiagnosticCaptureRef) -> Result<()> {
        let source =
            self.manifest.description.as_ref().ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
        if self.manifest.capture != reference.capture
            || self.sha256 != reference.manifest_sha256
            || source.captured_range()?.scope_id != reference.source_scope_id
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(())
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
