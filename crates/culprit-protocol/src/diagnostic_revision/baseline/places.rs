//! The saved state has a fixed number of places.
use super::*;
use crate::source_read::tests::{
    at,
    episode::{Episode, Signal, evidence},
    incident,
};

/// An open incident of an earlier run of the server. This sample says nothing about it.
fn earlier(run: usize) -> Episode {
    let scope = DiagnosticScope { native_epoch: Some(run.to_string()), ..incident(Signal::Waits).scope };
    Episode(EpisodeHistory::start(scope, Signal::Waits, at(0), evidence("first")).unwrap())
}

#[test]
fn a_new_incident_waits_until_one_may_go_and_no_open_one_ends_for_it() {
    let (scope, row, now, analyzed_at) = (incident(Signal::Waits).scope, evidence("sample"), at(1), at(2));
    let mut before = DiagnosticCheckpoint {
        controller_version: 1,
        target: scope.target.clone(),
        input: evidence("earlier").capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: (0..MAX_DIAGNOSTIC_EPISODES).map(earlier).collect::<Vec<_>>(),
    };
    before.episodes.sort_by(|one, other| one.0.id.cmp(&other.0.id));
    for one_may_go in [false, true] {
        if one_may_go {
            before.episodes[7].0.lifecycle = DiagnosticLifecycle::Uncertain;
        }
        let input = row.capture_ref();
        let mut batch =
            ObservationBatch::admit(Some(&before), &[], &scope, &input, &now, analyzed_at.as_str()).unwrap();
        assert_eq!(batch.observe(&Signal::Waits, &row, |_, _| Ok(())).unwrap(), one_may_go);
        let commit = batch.finish().unwrap();
        assert_eq!(commit.checkpoint.episodes.len(), MAX_DIAGNOSTIC_EPISODES);
        let incident = episode_id(&scope, &Signal::Waits, &row).unwrap();
        if one_may_go {
            assert!(commit.refusals.is_empty());
            assert!(commit.checkpoint.episodes.iter().any(|episode| episode.0.id == incident));
            assert!(!commit.checkpoint.episodes.contains(&before.episodes[7]));
        } else {
            let opened_by = Signal::Waits.opened_by().to_owned();
            assert_eq!(commit.refusals, [DiagnosisRefusal::NoRoom { incident, opened_by }]);
            assert!(commit.revisions.is_empty() && commit.checkpoint.episodes == before.episodes);
        }
    }
}
