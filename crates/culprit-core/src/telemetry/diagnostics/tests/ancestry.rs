use super::{
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle,
    DiagnosticRecoveryProof, DiagnosticReport, NativeRecordIdentity, TelemetryStream, batch_id, digest, reference,
    revision,
};
use crate::telemetry::{
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusUpdate, EngineDiagnosis,
};
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_protocol::{
    DiagnosticAncestryRole, DiagnosticAncestryTarget, MAX_DIAGNOSTIC_EPISODES, blocking::PollWatches,
    collector_diagnostics::forget_oldest,
};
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
    row.episode.report = Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait {
        observation: result.clone(),
        blocking_contexts: vec![],
        after_wait: false,
    })));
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
    repeated.manifest_sha256 = digest(b"another manifest for the original capture").into();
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
    use culprit_protocol::{
        collector_diagnostics::{IncidentViolation, UpdateViolation},
        diagnostic_revision::TransitionViolation,
    };
    let prior = super::episode();
    let row =
        DiagnosticRevision::between(Some(&prior), closed_revision().episode, "2026-11-14T08:01:00Z").unwrap().unwrap();
    let previous = DiagnosticCheckpoint {
        controller_version: row.controller_version,
        target: prior.scope.target.clone(),
        input: prior.latest.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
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
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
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
        Some(UpdateViolation::Incidents(
            [(
                update.revisions[0].episode.id.clone(),
                IncidentViolation::Transition(TransitionViolation::PreviousRevision)
            )]
            .into()
        ))
    );
}

#[test]
fn an_incident_that_is_over_gets_a_better_answer_only_as_the_successor_of_its_end() {
    use crate::{collector_diagnostics::DiagnosticUpdate, telemetry::DiagnosticCheckpoint};
    use culprit_protocol::{
        collector_diagnostics::{IncidentViolation, UpdateViolation},
        diagnostic_revision::TransitionViolation,
    };
    let over = closed_revision().episode;
    let hour = reference("hour of the history").capture_ref();
    let row = over.with_query_history(&hour, "2026-11-14T09:01:00Z").unwrap().unwrap();
    assert!(over.adds_only_query_history(&row.episode));
    assert!(row.referenced_evidence().unwrap().iter().any(|link| link.target.capture_ref() == hour));
    let empty = DiagnosticCheckpoint {
        controller_version: row.controller_version,
        target: over.scope.target.clone(),
        input: hour,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    let mut update = DiagnosticUpdate {
        step_id: digest(b"a later read"),
        analyzed_at: row.analyzed_at.clone(),
        checkpoint: empty.clone(),
        revisions: vec![row],
        historical_episodes: vec![over.clone()],
    };
    let transition = update.checked_transition(Some(&empty)).unwrap();
    assert_eq!(transition.previous(&over.id), Some(&over));
    assert!(transition.capture_ids().any(|id| id == "hour of the history"));

    update.historical_episodes = vec![super::episode()];
    assert_eq!(update.checked_transition(Some(&empty)).err(), Some(UpdateViolation::History), "that one isn't over");
    update.historical_episodes.clear();
    assert_eq!(
        update.checked_transition(Some(&empty)).err(),
        Some(UpdateViolation::Incidents(
            [(over.id.clone(), IncidentViolation::Transition(TransitionViolation::PreviousRevision))].into()
        ))
    );
}

#[test]
fn transition_requires_a_matching_checkpoint_history_membership_and_analysis_clock() {
    use crate::{
        collector_diagnostics::DiagnosticUpdate,
        telemetry::{DiagnosticCheckpoint, DiagnosticRevision},
    };
    use culprit_protocol::collector_diagnostics::{IncidentViolation, UpdateViolation};
    let row = DiagnosticRevision::between(None, super::episode(), "2026-11-14T08:01:00Z").unwrap().unwrap();
    let mut update = DiagnosticUpdate {
        step_id: digest(b"first observation"),
        analyzed_at: row.analyzed_at.clone(),
        checkpoint: DiagnosticCheckpoint {
            controller_version: row.controller_version,
            target: row.episode.scope.target.clone(),
            input: row.episode.latest.capture_ref(),
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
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
    let only_this =
        UpdateViolation::Incidents([(update.revisions[0].episode.id.clone(), IncidentViolation::Revision)].into());
    update.revisions.push(update.revisions[0].clone());
    assert_eq!(update.checked_transition(None).err().as_ref(), Some(&only_this));
    update.revisions.pop();
    update.analyzed_at = culprit_model::UtcInstant::parse("2026-11-14T08:01:00.000000001Z").unwrap();
    assert_eq!(update.checked_transition(None).err(), Some(only_this));
}

#[test]
fn only_the_oldest_uncertain_incidents_can_leave_a_checkpoint_without_a_revision() {
    use crate::collector_diagnostics::DiagnosticUpdate;
    let at = |second: u32| culprit_model::UtcInstant::parse(&format!("2026-11-14T08:00:{second:02}Z")).unwrap();
    let incidents = [1_u32, 2, 3, 4].map(|second| {
        let (first, page) = (reference("baseline"), format!("5:1:4{second}"));
        let signal = super::page_signal(&first, &page);
        let mut incident = DiagnosticEpisode::start(super::activity_scope(), signal, at(second), first).unwrap();
        // The oldest one is still observed.
        incident.lifecycle = if second == 1 { DiagnosticLifecycle::Active } else { DiagnosticLifecycle::Uncertain };
        incident
    });
    let update = |kept: &[usize]| DiagnosticUpdate {
        step_id: digest(b"make room"),
        analyzed_at: at(5),
        checkpoint: DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: incidents[0].scope.target.clone(),
            input: reference("baseline").capture_ref(),
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: kept.iter().map(|index| incidents[*index].clone()).collect(),
        },
        revisions: vec![],
        historical_episodes: vec![],
    };
    let previous = update(&[0, 1, 2, 3]).checkpoint;
    for (kept, allowed) in [
        (&[0, 1, 2, 3][..], true),
        (&[0, 2, 3], true),
        (&[0], true),
        (&[0, 1, 2], false),
        (&[0, 1, 3], false),
        (&[1, 2, 3], false),
    ] {
        assert_eq!(update(kept).checked_transition(Some(&previous)).is_ok(), allowed, "{kept:?}");
    }
    let mut full = previous.episodes;
    for left in [&[0, 2, 3][..], &[0, 3], &[0]] {
        assert!(forget_oldest(&mut full));
        assert_eq!(full, update(left).checkpoint.episodes);
    }
    assert!(!forget_oldest(&mut full));
}

/// Its answer would reach nobody. So it stays while anybody else can go, and then the oldest goes alone and is named.
#[test]
fn an_incident_that_the_server_is_being_asked_about_makes_room_last() {
    use crate::collector_diagnostics::DiagnosticUpdate;
    use culprit_protocol::diagnostic_revision::RevisionSignal;
    let at = |second: i64| culprit_model::UtcInstant::parse(&format!("2026-11-14T08:00:{second:02}Z")).unwrap();
    // The first two are being asked about, the last three are still observed.
    let incidents = (0..8)
        .map(|index| {
            let first = reference("baseline");
            let signal = super::page_signal(&first, &format!("5:1:{}", index + 1));
            let mut incident = DiagnosticEpisode::start(super::activity_scope(), signal, at(index), first).unwrap();
            incident.lifecycle = if index < 5 { DiagnosticLifecycle::Uncertain } else { DiagnosticLifecycle::Active };
            if index < 2 {
                incident.analysis = DiagnosticAnalysisStatus::Collecting;
            }
            incident
        })
        .collect::<Vec<_>>();
    let keeping = |kept: &[usize]| DiagnosticUpdate {
        step_id: digest(b"make room"),
        analyzed_at: at(9),
        checkpoint: DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: incidents[0].scope.target.clone(),
            input: reference("baseline").capture_ref(),
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: kept.iter().map(|index| incidents[*index].clone()).collect(),
        },
        revisions: vec![],
        historical_episodes: vec![],
    };
    let previous = keeping(&[0, 1, 2, 3, 4, 5, 6, 7]).checkpoint;
    let mut full = previous.episodes.clone();
    for (left, forgotten) in
        [(&[0, 1, 4, 5, 6, 7][..], &[][..]), (&[0, 1, 5, 6, 7], &[]), (&[1, 5, 6, 7], &[0]), (&[5, 6, 7], &[0, 1])]
    {
        assert!(forget_oldest(&mut full));
        let update = keeping(left);
        assert_eq!(full, update.checkpoint.episodes);
        assert!(update.checked_transition(Some(&previous)).is_ok(), "{left:?}");
        let named = forgotten.iter().map(|index: &usize| &incidents[*index]);
        let named = named.map(|incident| (incident.id.as_str(), incident.signal.opened_by())).collect();
        assert_eq!(update.forgotten_questions(Some(&previous)), named, "{left:?}");
    }
    assert!(!forget_oldest(&mut full), "none of these may leave");
    assert!(keeping(&[1, 2, 3, 4, 5, 6, 7]).checked_transition(Some(&previous)).is_err(), "others could have gone");
}

#[test]
fn a_new_incident_finds_room_among_as_many_uncertain_ones_as_a_checkpoint_holds() {
    let start = culprit_model::UtcInstant::parse("2026-11-14T08:00:00Z").unwrap();
    let mut incidents = (0..=MAX_DIAGNOSTIC_EPISODES)
        .map(|index| {
            let (first, page) = (reference("baseline"), format!("5:1:{}", index + 1));
            let signal = super::page_signal(&first, &page);
            let seen = start.datetime() + chrono::TimeDelta::seconds(index as i64);
            let seen = culprit_model::UtcInstant::parse(&seen.to_rfc3339()).unwrap();
            let mut incident = DiagnosticEpisode::start(super::activity_scope(), signal, seen, first).unwrap();
            // The oldest one is still observed.
            incident.lifecycle = if index == 0 { DiagnosticLifecycle::Active } else { DiagnosticLifecycle::Uncertain };
            incident
        })
        .collect::<Vec<_>>();
    let (target, input) = (incidents[0].scope.target.clone(), reference("baseline").capture_ref());
    let publish = |incidents: &[DiagnosticEpisode]| {
        DiagnosticFocusUpdate::publish(
            &target,
            &input,
            PollWatches::default(),
            vec![],
            vec![],
            incidents.to_vec(),
            vec![],
        )
        .map(|commit| commit.checkpoint)
    };
    let kept = publish(&incidents).unwrap().episodes;
    assert_eq!(kept[0], incidents[0]);
    assert_eq!(kept[1..], incidents[1 + MAX_DIAGNOSTIC_EPISODES / 4..]);

    for incident in &mut incidents {
        incident.lifecycle = DiagnosticLifecycle::Active;
    }
    assert!(publish(&incidents).is_err(), "none of these may leave");
}
