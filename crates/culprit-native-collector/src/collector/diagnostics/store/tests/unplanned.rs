//! An incident whose next step can't be planned costs neither the other incidents nor what it has found itself.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze, planning},
};
use culprit_protocol::DiagnosisRefusal;
use std::collections::BTreeSet;

struct Database {
    files: Files,
    policies: DiagnosticPolicies,
    _root: tempfile::TempDir,
}
impl Database {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let policies =
            DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
        Self {
            files: Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap(),
            policies: policies.unwrap().with_recipes("fixture", vec![]).unwrap(),
            _root: root,
        }
    }
    /// A sample with two requests that wait for a page each, and what the observer makes of it.
    fn sample(&mut self, second: u32) -> (DiagnosticInput, DiagnosticUpdate) {
        let sample = baseline(&mut self.files, vec![waiting("42"), waiting("43")], true, second);
        let input = self.files.diagnostic_input(&sample.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
        let at = format!("2026-11-14T08:01:{second:02}Z");
        let update = analyze(&input, &ActivityPolicy::default(), &at, None).unwrap().update;
        assert_eq!(update.checkpoint.episodes.len(), 2);
        assert!(update.checkpoint.episodes.iter().all(|episode| episode.analysis.needs_work()));
        (input, update)
    }
    fn plan(&self, input: &DiagnosticInput, update: &mut DiagnosticUpdate) -> BTreeSet<DiagnosisRefusal> {
        planning::qualify_questions(input, self.policies.assignment(input).unwrap(), update).unwrap()
    }
}

/// A request with everything that the question about its page needs. Each session waits for a page of its own, because
/// those that wait for the same one have one incident together.
fn waiting(session: &str) -> ActivityObservation {
    let mut row = focus::page_activity();
    row.key.session.id = session.into();
    row.wait.as_mut().unwrap().identified_resources[0].native.id = format!("5:1:{session}");
    row.elapsed_ms = Some(culprit_model::Counter::new(1_000));
    row
}

fn not_planned(rule: Option<&str>) -> Option<DiagnosticAnalysisIssue> {
    Some(DiagnosticAnalysisIssue::NotPlanned { rule: rule.map(str::to_owned) })
}

#[test]
fn an_incident_without_its_row_says_so_and_the_next_poll_plans_it() {
    let mut database = Database::new();
    let (mut input, observed) = database.sample(0);
    let mut planned = observed.clone();
    assert!(database.plan(&input, &mut planned).is_empty());

    let lost = observed.checkpoint.episodes[0].clone();
    input.rows.retain(|row| row.reference != lost.latest);
    let mut update = observed;
    let rule = "diagnostic.planning.incident_row_present";
    let refused = DiagnosisRefusal::Incident { incident: lost.id.clone(), rule: Some(rule.into()) };
    assert_eq!(database.plan(&input, &mut update), [refused].into());
    let [without, other] = &update.checkpoint.episodes[..] else { panic!("both incidents stay") };
    assert_eq!((&without.id, without.analysis), (&lost.id, DiagnosticAnalysisStatus::Deferred));
    assert_eq!(without.issue, not_planned(Some(rule)));
    assert_eq!(other, &planned.checkpoint.episodes[1], "the other one is planned as always");
    assert_eq!(update.revisions.len(), 2, "both are in the history");

    let input = database.files.diagnostic_input(&input.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION);
    database.files.commit_diagnostics(input.unwrap(), update).unwrap();
    let (input, mut later) = database.sample(5);
    assert!(database.plan(&input, &mut later).is_empty());
    for (later, planned) in later.checkpoint.episodes.iter().zip(&planned.checkpoint.episodes) {
        assert_eq!((&later.id, later.analysis, &later.issue), (&planned.id, planned.analysis, &planned.issue));
    }
}

/// The observer has the worst incident first, and whoever makes room relies on it.
#[test]
fn planning_leaves_the_incidents_in_the_order_of_the_observer() {
    for turned in [false, true] {
        let mut database = Database::new();
        let (input, mut update) = database.sample(0);
        if turned {
            update.revisions.reverse();
        }
        let incidents = |update: &DiagnosticUpdate| {
            update.revisions.iter().map(|revision| revision.episode.id.clone()).collect::<Vec<_>>()
        };
        let observed = incidents(&update);
        assert_eq!(observed.len(), 2);
        assert!(database.plan(&input, &mut update).is_empty());
        assert_eq!(incidents(&update), observed);
    }
}

#[test]
fn a_step_that_the_history_cannot_take_is_left_out_and_the_incident_stays() {
    // The incident says so, unless it already knows a reason that lasts.
    for (known, stays) in [(DiagnosticAnalysisIssue::Queued, false), (DiagnosticAnalysisIssue::Unsupported, true)] {
        let mut database = Database::new();
        let (input, mut update) = database.sample(0);
        assert!(database.plan(&input, &mut update).is_empty());
        let planned = update.checkpoint.episodes.clone();
        let observed = update.revisions.iter_mut().find(|revision| revision.episode.id == planned[0].id).unwrap();
        observed.episode.issue = Some(known.clone());
        // A finished analysis has nothing that is still missing, so no history takes both.
        update.checkpoint.episodes[0].analysis = DiagnosticAnalysisStatus::Recorded;
        let refused = planning::rebuild_revisions(&input, &mut update).unwrap();
        let [DiagnosisRefusal::Incident { incident, rule }] = &refused.iter().collect::<Vec<_>>()[..] else {
            panic!("one incident is refused: {refused:?}")
        };
        assert_eq!(incident, &planned[0].id);
        assert!(rule.is_some());
        let [without, other] = &update.checkpoint.episodes[..] else { panic!("both incidents stay") };
        assert_eq!(
            (without.first.clone(), without.analysis),
            (planned[0].first.clone(), DiagnosticAnalysisStatus::Deferred)
        );
        assert_eq!(without.issue, if stays { Some(known) } else { not_planned(rule.as_deref()) });
        assert_eq!(other, &planned[1]);
        assert!(update.revisions.iter().all(DiagnosticRevision::is_valid));
        assert_eq!(update.revisions.len(), 2);
    }
}
