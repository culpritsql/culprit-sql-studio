//! The local association lives in the same authenticated manifest as the artifact list.
use culprit_core::telemetry::CollectionManifest;
use culprit_model::CaptureIdentity;
use culprit_model::{Error, Result, locate_error};
use serde::{Deserialize, Serialize};

use super::{completed_capture::CaptureBinding, journal::Capture, problem};
use culprit_model::error_detail::OutboxProblem;

pub(super) const MISMATCH: &str = "outbox.receipt.saved_binding_matches";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedBindingSeal {
    capture: CaptureIdentity,
    route: CaptureBinding,
}

impl SavedBindingSeal {
    pub(super) fn for_capture(capture: &Capture) -> Option<Self> {
        capture.binding.as_ref().map(|route| Self { capture: capture.identity.clone(), route: route.clone() })
    }

    pub(super) fn require_matches(binding: Option<&Self>, capture: &Capture) -> Result<()> {
        if binding != Self::for_capture(capture).as_ref() {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.receipt.saved_binding_matches"));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct ManifestWithBinding<'a, Manifest = CollectionManifest> {
    #[serde(flatten)]
    pub manifest: &'a Manifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_saved_binding: Option<&'a SavedBindingSeal>,
}

#[derive(Deserialize)]
pub(crate) struct ManifestRead<Manifest = CollectionManifest> {
    #[serde(flatten)]
    pub manifest: Manifest,
    pub local_saved_binding: Option<SavedBindingSeal>,
}

pub(crate) fn sealed_manifest_value(value: &ManifestRead) -> Result<serde_json::Value> {
    serde_json::to_value(ManifestWithBinding {
        manifest: &value.manifest,
        local_saved_binding: value.local_saved_binding.as_ref(),
    })
    .map_err(|_| locate_error!(problem(OutboxProblem::Integrity), "outbox.manifest.shape_encodes"))
}

pub fn is_capture_binding_mismatch(error: &Error) -> bool {
    error.diagnostic().and_then(|diagnostic| diagnostic.locator()) == Some(MISMATCH)
}

pub(super) fn prerequisites(
    selection: &culprit_core::telemetry::CollectionSelection,
) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    // Some authenticated Activity prerequisites, including maintenance progress, are not diagnostic questions.
    if let Some(focus) = selection.focus() {
        ids.insert(focus.parent.capture.observation_id.clone());
    }
    if let Some(focus) = culprit_core::telemetry::DiagnosticFocus::from_selection(selection) {
        ids.extend(focus.references().map(|reference| reference.capture.observation_id.clone()));
    }
    if let Some(activity) = super::page_selection::task_activity(selection) {
        ids.insert(activity.capture.observation_id.clone());
    }
    ids
}

impl super::Files {
    pub(super) fn inherited_binding(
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

    pub(super) fn require_parent_owner(&self, observation: &str, saved_id: &str) -> Result<()> {
        if !self.authenticated_binding(observation)?.is_some_and(|binding| binding.id == saved_id) {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        Ok(())
    }

    pub(super) fn require_exact_parent(
        &self,
        reference: &culprit_core::telemetry::DiagnosticCaptureRef,
        saved_id: &str,
    ) -> Result<()> {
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
            || capture.state == culprit_core::telemetry::OutboxCaptureState::Evicting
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
