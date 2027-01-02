//! The saved route and observation share one authenticated manifest envelope.
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::{CaptureIdentity, Error, ErrorDetail, Result, locate_error};
use serde::{Deserialize, Serialize};

/// The immutable saved connection and its exact generation at collection admission.
#[derive(Clone, Copy, Debug)]
pub struct CaptureRoute<'a> {
    pub id: &'a str,
    pub generation: &'a str,
}
impl CaptureRoute<'_> {
    pub fn validate(self) -> Result<()> {
        if self.id.is_empty()
            || self.id.len() > 64
            || self.id.starts_with('.')
            || !self.id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            || !valid_generation(self.generation)
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }
}

fn valid_generation(value: &str) -> bool {
    let Some((incarnation, counter)) = value.split_once('-') else { return false };
    incarnation.len() == 32
        && incarnation.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        && counter.len() == 16
        && counter.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        && u64::from_str_radix(counter, 16).is_ok_and(|value| value > 0)
}

/// A derived capture can have one owner without a single common generation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureBinding {
    pub id: String,
    pub generation: Option<String>,
}
impl From<CaptureRoute<'_>> for CaptureBinding {
    fn from(route: CaptureRoute<'_>) -> Self {
        Self { id: route.id.into(), generation: Some(route.generation.into()) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedBindingSeal {
    capture: CaptureIdentity,
    route: CaptureBinding,
}

impl SavedBindingSeal {
    pub fn new(capture: CaptureIdentity, route: CaptureBinding) -> Self {
        Self { capture, route }
    }

    pub fn into_route(self, expected: &CaptureIdentity) -> Result<CaptureBinding> {
        if self.capture != *expected {
            return Err(locate_error!(OutboxProblem::Integrity.error(), "outbox.receipt.saved_binding_capture"));
        }
        Ok(self.route)
    }
}

#[derive(Serialize)]
pub struct ManifestWithBinding<'a, Manifest> {
    #[serde(flatten)]
    pub manifest: &'a Manifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_saved_binding: Option<&'a SavedBindingSeal>,
}

#[derive(Deserialize)]
pub struct ManifestRead<Manifest> {
    #[serde(flatten)]
    pub manifest: Manifest,
    pub local_saved_binding: Option<SavedBindingSeal>,
}

pub fn sealed_manifest_value<Manifest: Serialize>(value: &ManifestRead<Manifest>) -> Result<serde_json::Value> {
    serde_json::to_value(ManifestWithBinding {
        manifest: &value.manifest,
        local_saved_binding: value.local_saved_binding.as_ref(),
    })
    .map_err(|_| locate_error!(OutboxProblem::Integrity.error(), "outbox.manifest.shape_encodes"))
}

pub fn is_capture_binding_mismatch(error: &Error) -> bool {
    error.detail == Some(ErrorDetail::Outbox(OutboxProblem::OtherBinding))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One of an earlier configuration is passed over. One that is damaged is reported.
    #[test]
    fn a_capture_of_another_configuration_is_told_apart_from_a_damaged_one() {
        for (problem, is_other) in [(OutboxProblem::OtherBinding, true), (OutboxProblem::Integrity, false)] {
            assert_eq!(is_capture_binding_mismatch(&problem.error()), is_other, "{problem:?}");
        }
    }
}
