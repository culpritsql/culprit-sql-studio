//! A sample that can't be diagnosed ends with the rule that it broke. Whatever comes after it is diagnosed.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, Planted, analyze, analyze_pending, save},
    outbox::Outbox,
};
use culprit_collector::diagnostics::DiagnosticTurn;
use culprit_core::collector_diagnostics::Diagnosis;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{DiagnosisRefusal, MAX_DIAGNOSTIC_EPISODES, TelemetryStream};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn a_sample_that_breaks_a_rule_changes_no_incident_and_the_next_one_is_diagnosed() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    for second in [0, 2, 4, 6, 8] {
        baseline(&mut files, vec![activity("42")], true, second);
    }
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let (policies, cancellation) = (
        DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap(),
        CancellationToken::new(),
    );
    // The second poll that sees the request at work opens the incident.
    assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 2, None).await.unwrap(), 2);
    let incidents = async |outbox: &Outbox| {
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
        page.checkpoints.into_iter().next().unwrap().episodes
    };
    let open = incidents(&outbox).await;
    assert!(!open.is_empty());

    let content = Box::new(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let broken = locate_error!(CollectionStop::InvalidPage.error(), "diagnostic.history.groups");
    assert!(matches!(save(&mut outbox, content, Err(broken)).await.unwrap(), DiagnosticTurn::Committed));

    let large = Box::new(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let ongoing = (1..MAX_DIAGNOSTIC_EPISODES as i64).map(|index| {
        let mut incident = uncertain::before_the_restart(&open[0], index);
        incident.lifecycle = DiagnosticLifecycle::Active;
        incident
    });
    let too_much = update(&large, ongoing.collect(), "too much");
    assert!(matches!(
        save(&mut outbox, large, Ok(Diagnosis::from(too_much))).await.unwrap(),
        DiagnosticTurn::Committed
    ));

    assert_eq!(incidents(&outbox).await, open);
    let refused = ["diagnostic.commit.size", "diagnostic.history.groups"]
        .map(|rule| (("fixture".to_owned(), DiagnosisRefusal::Content { rule: Some(rule.into()) }), 1));
    assert_eq!(outbox.delivery().newest_refusals(), BTreeMap::from(refused));

    assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 9, None).await.unwrap(), 1);
    let later = incidents(&outbox).await;
    assert_eq!(later.len(), open.len());
    assert!(later.iter().zip(&open).all(|(later, open)| later.id == open.id && later.last_seen_at > open.last_seen_at));
}

/// The same for a diagnosis that breaks a rule of the history itself, whichever of its incidents it is about.
#[tokio::test]
async fn a_diagnosis_that_the_history_refuses_ends_its_sample_and_nothing_else() {
    for refused in [Planted::BrokenRule, Planted::TooLarge] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        for second in [0, 2, 4] {
            baseline(&mut files, vec![activity("42")], true, second);
        }
        drop(files);
        let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
        outbox.recover().await.unwrap();
        let plant = |refused: Option<Planted>| {
            move || {
                move |files: &mut Files| {
                    files.planted = Some(Box::new(move |_| refused));
                    Ok(())
                }
            }
        };
        let subject = CollectionSubject::Database;
        let policies = DiagnosticPolicies::for_activity("fixture", subject, ActivityPolicy::default()).unwrap();
        let cancellation = CancellationToken::new();
        // One poll alone opens no incident, so nothing of its diagnosis can break a rule.
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 1, None).await.unwrap(), 1);
        outbox.files.run(plant(Some(refused))).await.unwrap();
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 1, None).await.unwrap(), 1);
        let rule = Some("diagnostic.commit.planted".to_owned());
        let counted = BTreeMap::from([(("fixture".to_owned(), DiagnosisRefusal::Content { rule }), 1)]);
        assert_eq!(outbox.delivery().newest_refusals(), counted);
        let incidents = async |outbox: &Outbox| {
            let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
            page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).count()
        };
        assert_eq!(incidents(&outbox).await, 0);

        outbox.files.run(plant(None)).await.unwrap();
        assert_eq!(
            analyze_pending(&mut outbox, &policies, &cancellation, 9, None).await.unwrap(),
            1,
            "only the next one"
        );
        assert_eq!(incidents(&outbox).await, 1);
        assert_eq!(outbox.delivery().newest_refusals(), counted);
    }
}

/// Only a change that is wrong itself may be left out. A file that isn't what was saved ends the run.
#[test]
fn damage_is_never_taken_for_a_change_that_breaks_a_rule() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let mut analyzed = |second| {
        let sample = baseline(&mut files, vec![activity("42")], true, second).observation_id;
        let input = files.diagnostic_input(&sample, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
        let update = analyze(&input, &ActivityPolicy::default(), "2026-11-14T08:01:00Z", None).unwrap().update;
        files.commit_diagnostics(input, update).unwrap();
        sample
    };
    analyzed(0);
    let sample = analyzed(2);

    let input = files.diagnostic_input(&sample, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let mut checkpoint = input.checkpoint.clone().unwrap();
    let before = &checkpoint.episodes[0];
    let mut next = before.clone();
    next.analysis = DiagnosticAnalysisStatus::Unresolved;
    next.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    let revision = DiagnosticRevision::between(Some(before), next, "2026-11-14T08:01:01Z").unwrap().unwrap();
    checkpoint.episodes[0] = revision.episode.clone();
    let change = DiagnosticUpdate {
        historical_episodes: vec![],
        step_id: digest(b"one reason"),
        analyzed_at: revision.analyzed_at.clone(),
        revisions: vec![revision],
        checkpoint,
    };
    let mut wrong = change.clone();
    wrong.historical_episodes = input.checkpoint.clone().unwrap().episodes;
    assert!(matches!(files.commit_change(&input, wrong), Err(Rejected::Rule(_))));
    let unchanged = files.diagnostic_input(&sample, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    assert_eq!((&unchanged.checkpoint, &unchanged.expected_head), (&input.checkpoint, &input.expected_head));

    let saved = path.join("captures").join(&sample).join(TelemetryStream::ActivityObservations.file_name());
    let bytes = std::fs::read(&saved).unwrap();
    std::fs::write(&saved, &bytes[..bytes.len() - 1]).unwrap();
    assert!(matches!(files.commit_change(&input, change), Err(Rejected::Failed(_))));
}
