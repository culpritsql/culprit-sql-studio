//! For tests that start with an open case of a long-running request. One poll alone never opens it.
use super::{CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint};
use crate::telemetry::DIAGNOSTIC_CONTROLLER_VERSION;
use culprit_checks::blocking::watched;
use culprit_model::UtcInstant;

/// What a poll left that was taken a second before this one and opened nothing.
pub fn a_second_earlier(source: &CollectionDescription, input: &DiagnosticCaptureRef) -> DiagnosticCheckpoint {
    let at = &source.observation.activity().expect("an activity poll").at;
    let earlier = culprit_model::parse_utc_instant(at).expect("a valid time") - std::time::Duration::from_secs(1);
    let earlier = UtcInstant::parse(&earlier.to_rfc3339()).expect("a valid time");
    DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: source.target.clone(),
        input: input.clone(),
        watches: watched(None, (&source.partition, &input.source_scope_id), &earlier, true).into(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    }
}
