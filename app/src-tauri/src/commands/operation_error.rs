//! Immediate desktop replies keep server text separate from the public error and attempt data.
use culprit_core::{ObservedProbeAttempt, ObservedScanAttempt};
use culprit_model::PresentedJson;
use culprit_model::{Roster, error::Error, reports::provider_acquisition::ProbeOutcome};
use serde::Serialize;

pub(super) type DesktopResult<T> = Result<T, DesktopError>;

#[derive(Serialize)]
pub(crate) struct DesktopError {
    #[serde(flatten)]
    error: Error,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_detail: Option<String>,
}

impl DesktopError {
    pub(super) fn for_call(asked_for: Option<bool>) -> impl FnOnce(Error) -> Self + Copy {
        move |error| Self { native_detail: operation_detail(&error, asked_for), error }
    }
}

#[derive(Serialize)]
pub(crate) struct DesktopAttempt {
    #[serde(flatten)]
    attempt: PresentedJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_route: Option<culprit_workspace::ScanRecoveryRoute>,
}

impl DesktopAttempt {
    pub(super) fn scan(
        attempt: ObservedScanAttempt,
        asked_for: Option<bool>,
        recovery_route: Option<culprit_workspace::ScanRecoveryRoute>,
        roster: &Roster,
    ) -> culprit_model::error::Result<Self> {
        let native_detail = match &attempt {
            ObservedScanAttempt::Complete { .. } => None,
            ObservedScanAttempt::Failed { error, .. }
            | ObservedScanAttempt::NativeWorkUnconfirmed { error, .. }
            | ObservedScanAttempt::FinalizationFailed { error, .. } => operation_detail(error, asked_for),
        };
        let recovery_route =
            if matches!(attempt, ObservedScanAttempt::Complete { .. }) { None } else { recovery_route };
        let attempt = match &attempt {
            ObservedScanAttempt::Complete { report } => super::presentation::for_report(roster, report, &attempt)?,
            _ => super::presentation::granted(roster, &attempt)?,
        };
        Ok(Self { attempt, native_detail, recovery_route })
    }

    pub(super) fn probe(
        attempt: ObservedProbeAttempt,
        asked_for: Option<bool>,
        roster: &Roster,
    ) -> culprit_model::error::Result<Self> {
        let native_detail = match &attempt.outcome {
            ProbeOutcome::Connected { .. } => None,
            ProbeOutcome::Failed { error }
            | ProbeOutcome::NativeWorkUnconfirmed { error, .. }
            | ProbeOutcome::FinalizationFailed { error, .. } => operation_detail(error, asked_for),
        };
        let attempt = PresentedJson(culprit_workspace::present_probe_attempt(&attempt, roster)?);
        Ok(Self { attempt, native_detail, recovery_route: None })
    }
}

fn operation_detail(error: &Error, asked_for: Option<bool>) -> Option<String> {
    if asked_for != Some(true) {
        return None;
    }
    culprit_model::error::local_operation_error_detail(error).map(|mut detail| {
        detail.retain(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'));
        detail
    })
}

#[cfg(test)]
mod tests;
