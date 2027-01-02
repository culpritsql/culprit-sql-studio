//! What an observation finds of the incidents before it. Each scope and each statement has its own.
use super::*;
use crate::{
    diagnostic_revision::NotFollowed,
    diagnostic_scope::DiagnosticPopulation,
    source_read::tests::{
        at,
        episode::{Episode, Never, Signal, evidence},
        incident,
    },
};
use culprit_model::{Digest, NativeIdentity, derived_diagnosis::CollectedQueryPopulation};

type Scope = DiagnosticScope<Never>;

/// One of several histories of the same database.
fn history(name: &str) -> Scope {
    let identity = NativeIdentity::new(name);
    let population = DiagnosticPopulation::QueryHistory { history: CollectedQueryPopulation::Population { identity } };
    DiagnosticScope { population, ..incident(Signal::Waits).scope }
}

/// An incident that began with this row.
fn began(scope: &Scope, row: &str) -> Episode {
    Episode(EpisodeHistory::start(scope.clone(), Signal::Work, at(0), evidence(row)).unwrap())
}

fn given_up(scope: &Scope, row: &str, since: u32) -> Episode {
    let mut given_up = began(scope, row);
    given_up.0.lifecycle = DiagnosticLifecycle::NotFollowed;
    given_up.0.not_followed = Some(NotFollowed { rule: None, since: at(since) });
    given_up
}

fn paused(scope: &Scope, row: &str) -> Episode {
    let mut paused = began(scope, row);
    paused.0.lifecycle = DiagnosticLifecycle::Resolved;
    let capture = evidence("quiet").capture_ref();
    paused.0.recovery = Some(DiagnosticRecoveryProof::QuietHours { capture, since: at(1), until: at(2) });
    paused
}

/// What `look` sees of these incidents and ended statements in a later observation of the history "one".
fn seen<T>(
    mut episodes: Vec<Episode>,
    ended: Vec<EndedStatement>,
    look: impl FnOnce(&ObservationBatch<'_, Episode>) -> T,
) -> T {
    episodes.sort_by(|one, other| one.0.id.cmp(&other.0.id));
    let (scope, row, now) = (history("one"), evidence("later"), at(30));
    let before = DiagnosticCheckpoint {
        controller_version: 1,
        target: scope.target.clone(),
        input: evidence("earlier").capture_ref(),
        watches: Default::default(),
        ended,
        recorded: vec![],
        episodes,
    };
    let input = row.capture_ref();
    look(&ObservationBatch::admit(Some(&before), &[], &scope, &input, &now, now.as_str()).unwrap())
}

#[test]
fn an_observation_tells_the_incidents_of_its_own_history_from_those_of_others() {
    let (one, two) = (history("one"), history("two"));
    let (own, beside) = (began(&one, "own"), began(&two, "beside"));
    let (own_pause, other_pause) = (paused(&one, "own pause"), paused(&two, "other pause"));
    let all = vec![own.clone(), beside.clone(), own_pause.clone(), other_pause, given_up(&two, "over", 1)];
    seen(all, vec![], |batch| {
        assert_eq!(batch.ongoing().collect::<Vec<_>>(), [&own]);
        assert_eq!(batch.ongoing_beside().collect::<Vec<_>>(), [&beside]);
        assert_eq!(batch.paused().collect::<Vec<_>>(), [&own_pause]);
    });
}

/// The new incident says that its trouble may be the same as that one, so it has to be one about the same.
#[test]
fn a_new_incident_names_the_last_one_about_the_same() {
    let (one, two) = (history("one"), history("two"));
    let mut other_trouble = given_up(&one, "other trouble", 9);
    other_trouble.0.signal = Signal::Listed;
    let last = given_up(&one, "last", 5);
    let all = vec![given_up(&one, "first", 3), last.clone(), given_up(&two, "other history", 9), other_trouble];
    let named = seen(all, vec![], |batch| batch.ended_unproven(&Signal::Work));
    assert_eq!(named.map(|earlier| (earlier.id, earlier.ended_at)), Some((last.0.id, at(5))));

    let statement = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let ended = |name: &str, scope: &Scope, hash: &str| EndedStatement {
        id: Digest::sha256(name.as_bytes()).into_string(),
        scope: scope.key().unwrap(),
        statement: statement(hash),
        last_seen_at: at(1),
    };
    let all = vec![
        ended("first", &one, "0x1"),
        ended("last", &one, "0x1"),
        ended("other history", &two, "0x1"),
        ended("other statement", &one, "0x2"),
    ];
    seen(vec![], all.clone(), |batch| {
        assert_eq!(batch.ended(&statement("0x1")).unwrap(), Some(&all[1]));
        assert_eq!(batch.ended(&statement("0x3")).unwrap(), None);
    });
}
