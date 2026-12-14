use super::{
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle,
    DiagnosticRecoveryProof, DiagnosticReport, NativeRecordIdentity, TelemetryStream, batch_id, digest, reference,
    revision,
};
use crate::telemetry::NativeDiagnosticReport;
use culprit_protocol::{DiagnosticAncestryRole, DiagnosticAncestryTarget};
#[test]
fn one_ancestry_walk_preserves_original_positions_and_independent_first_latest_peak_and_report_roles() {
    let mut row = revision();
    let later = reference("later-native-frame");
    row.episode.latest = later.clone();
    row.episode.peak = Some(later.clone());
    row.inputs.push(later.clone());
    let mut result = reference("actual-page-detail");
    result.stream = TelemetryStream::OperationalSamples;
    result.batch_id = batch_id(&result.capture.observation_id, result.stream).unwrap();
    result.native_key =
        NativeRecordIdentity::Operational { source: "page wait targets".into(), key: digest(b"original page point") };
    result.row_ordinal = 17;
    row.episode.report = Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait {
        observation: result.clone(),
        blocking_contexts: vec![],
    }));
    row.episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    row.inputs.push(result.clone());
    row.id = row.expected_id().unwrap();
    assert!(row.is_valid());
    let links = row.referenced_evidence().unwrap();
    let selected = |role, reference: &DiagnosticEvidenceRef| {
        links.iter().any(|link| {
            link.role == role && matches!(link.target,DiagnosticAncestryTarget::Record(actual) if actual == reference)
        })
    };
    assert!(selected(DiagnosticAncestryRole::FirstObservation, &row.episode.first));
    assert!(selected(DiagnosticAncestryRole::LatestObservation, &later));
    assert!(selected(DiagnosticAncestryRole::PeakObservation, &later));
    assert!(selected(DiagnosticAncestryRole::ReportedEvidence, &result));
    assert!(selected(DiagnosticAncestryRole::Input, &result));
    assert_eq!(result.row_ordinal, 17, "the walk does not reindex original stream positions");
}
fn closed_revision() -> crate::telemetry::DiagnosticRevision {
    let mut row = revision();
    row.controller_version = crate::telemetry::DIAGNOSTIC_CONTROLLER_VERSION;
    let empty = reference("qualified-empty-original").capture_ref();
    row.episode.lifecycle = DiagnosticLifecycle::Resolved;
    row.episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    row.episode.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    row.episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: empty });
    row.id = row.expected_id().unwrap();
    row
}

#[test]
fn qualified_recovery_names_its_empty_capture_without_manufacturing_a_representative_row() {
    let mut row = closed_revision();
    let empty = reference("qualified-empty-original").capture_ref();
    assert!(row.is_valid());
    let links = row.referenced_evidence().unwrap();
    assert!(links.iter().any(|link| link.role == DiagnosticAncestryRole::Recovery
        && matches!(link.target,DiagnosticAncestryTarget::Capture(capture) if capture == &empty)));
    assert!(!links.iter().any(
        |link| matches!(link.target,DiagnosticAncestryTarget::Record(reference) if reference.capture_ref() == empty)
    ));
    let mut conflicting = row.clone();
    let mut repeated = row.episode.first.capture_ref();
    repeated.manifest_sha256 = digest(b"another manifest for the original capture");
    conflicting.episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: repeated });
    conflicting.id = conflicting.expected_id().unwrap();
    assert!(!conflicting.is_valid());
    assert!(conflicting.referenced_evidence().is_err());

    row.id = digest(b"tampered revision body");
    assert!(row.referenced_evidence().is_err());
}

#[test]
fn terminal_transition_protects_the_empty_inventory_after_removing_the_last_episode() {
    use crate::telemetry::DiagnosticRevision;
    use crate::{collector_diagnostics::DiagnosticUpdate, telemetry::DiagnosticCheckpoint};
    use culprit_protocol::{collector_diagnostics::UpdateViolation, diagnostic_revision::TransitionViolation};
    let prior = super::episode();
    let row =
        DiagnosticRevision::between(Some(&prior), closed_revision().episode, "2026-11-14T08:01:00Z").unwrap().unwrap();
    let previous = DiagnosticCheckpoint {
        controller_version: row.controller_version,
        target: prior.scope.target.clone(),
        input: prior.latest.capture_ref(),
        episodes: vec![prior],
    };
    assert!(!row.episode.retained_in_checkpoint());
    let update = DiagnosticUpdate {
        step_id: digest(b"episode transition"),
        analyzed_at: row.analyzed_at.clone(),
        checkpoint: DiagnosticCheckpoint {
            controller_version: row.controller_version,
            target: row.episode.scope.target.clone(),
            input: reference("qualified-empty-original").capture_ref(),
            episodes: vec![],
        },
        revisions: vec![row],
        historical_episodes: vec![],
    };
    let transition = update.checked_transition(Some(&previous)).unwrap();
    assert_eq!(transition.capture_ids().collect::<Vec<_>>(), ["baseline", "qualified-empty-original"]);
    assert_eq!(transition.previous(&update.revisions[0].episode.id), previous.episodes.first());
    assert_eq!(
        update.checked_transition(None).err(),
        Some(UpdateViolation::Transition(TransitionViolation::PreviousRevision))
    );
}

#[test]
fn transition_requires_a_matching_checkpoint_history_membership_and_analysis_clock() {
    use crate::{
        collector_diagnostics::DiagnosticUpdate,
        telemetry::{DiagnosticCheckpoint, DiagnosticRevision},
    };
    use culprit_protocol::collector_diagnostics::UpdateViolation;
    let row = DiagnosticRevision::between(None, super::episode(), "2026-11-14T08:01:00Z").unwrap().unwrap();
    let mut update = DiagnosticUpdate {
        step_id: digest(b"first observation"),
        analyzed_at: row.analyzed_at.clone(),
        checkpoint: DiagnosticCheckpoint {
            controller_version: row.controller_version,
            target: row.episode.scope.target.clone(),
            input: row.episode.latest.capture_ref(),
            episodes: vec![],
        },
        revisions: vec![row],
        historical_episodes: vec![],
    };
    assert_eq!(update.checked_transition(None).err(), Some(UpdateViolation::Checkpoint));
    update.checkpoint.episodes.push(update.revisions[0].episode.clone());
    assert!(update.checked_transition(None).is_ok());
    update.historical_episodes.push(update.revisions[0].episode.clone());
    assert_eq!(update.checked_transition(None).err(), Some(UpdateViolation::History));
    update.historical_episodes.clear();
    update.revisions.push(update.revisions[0].clone());
    assert_eq!(update.checked_transition(None).err(), Some(UpdateViolation::Revision));
    update.revisions.pop();
    update.analyzed_at = culprit_model::UtcInstant::parse("2026-11-14T08:01:00.000000001Z").unwrap();
    assert_eq!(update.checked_transition(None).err(), Some(UpdateViolation::Revision));
}
