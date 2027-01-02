use super::*;
use crate::{
    CollectionTarget, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    EvidenceOrigin, NativeRecordIdentity, REPRESENTATION_VERSION, SourcePartition, TelemetryStream, batch_id,
    blocking::{CaseLink, KnownBy},
    diagnostic_revision::{
        EarlierIncident, EpisodeRevision, NotFollowed, ReadLacks, Told, TransitionViolation, UnseenEnd,
    },
    diagnostic_scope::{DiagnosticPopulation, DiagnosticScope},
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Digest, EngineId, MeasurementScope, NativeIdentity,
    derived_diagnosis::CollectedQueryPopulation,
    workload::{
        family::WorkExtent,
        heavy::{HeavyMeasure, HeavyWork},
    },
};

type History = EpisodeHistory<(), (), (), ()>;

/// Hours of the first day of May. Later ones are in the days after it.
fn at(hour: i64) -> UtcInstant {
    let first = UtcInstant::parse("2030-05-01T00:00:00Z").unwrap().datetime();
    UtcInstant::parse(&(first + chrono::TimeDelta::hours(hour)).to_rfc3339()).unwrap()
}

fn digest(name: &str) -> String {
    Digest::sha256(name.as_bytes()).into_string()
}

/// What the capture of this hour has about the statement.
fn seen_in(hour: i64) -> DiagnosticEvidenceRef {
    let capture = format!("hour-{hour}");
    let stream = TelemetryStream::QueryRuntime;
    DiagnosticEvidenceRef {
        origin: EvidenceOrigin::Capture,
        manifest_sha256: digest(&capture).into(),
        source_scope_id: digest("history"),
        stream,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new("1")),
        batch_id: batch_id(&capture, stream).unwrap(),
        record_id: digest("row").into(),
        payload_sha256: digest("payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
        capture: CaptureIdentity { observation_id: capture, revision: None },
    }
}

/// It was seen in the first hour of the day only.
fn open() -> History {
    let target: CollectionTarget =
        DatabaseIdentity::server(EngineId::from_static("made-up"), "orders", "db.invalid", 1000, None).into();
    EpisodeHistory {
        id: digest("incident"),
        scope: DiagnosticScope {
            target,
            partition: SourcePartition::Target,
            source: "history".into(),
            population: DiagnosticPopulation::QueryHistory { history: CollectedQueryPopulation::Unpartitioned },
            measurement_scope: MeasurementScope::Database,
            native_epoch: None,
            only_writer: false,
            hidden_start: None,
        },
        signal: (),
        revision: EpisodeRevision::FIRST,
        told: Told::first(),
        lifecycle: DiagnosticLifecycle::Active,
        analysis: DiagnosticAnalysisStatus::Recorded,
        report: None,
        source_reads: (),
        issue: None,
        first_seen_at: at(1),
        last_seen_at: at(1),
        first: seen_in(0),
        peak: None,
        latest: seen_in(0),
        recovery: None,
        recurrence: None,
        whole_hour: Vec::new(),
        answers: Vec::new(),
        earlier_texts: None,
        recorded_run: None,
        query_history: None,
        counted_around: None,
        can_be_named_later: false,
        has_every_text: false,
        goes_on_in: None,
        queue: None,
        moments: None,
        not_followed: None,
        unseen_end: None,
        earlier: None,
        hidden_run: None,
        investigation_event: None,
    }
}

/// Three quiet hours ended it.
fn over(history: History) -> History {
    let since = history.last_seen_at.clone();
    let until = UtcInstant::parse(&(since.datetime() + chrono::TimeDelta::hours(3)).to_rfc3339()).unwrap();
    let last = seen_in(99);
    let capture = DiagnosticCaptureRef {
        capture: last.capture,
        manifest_sha256: last.manifest_sha256,
        source_scope_id: last.source_scope_id,
    };
    History {
        lifecycle: DiagnosticLifecycle::Resolved,
        recovery: Some(DiagnosticRecoveryProof::QuietHours { capture, since, until }),
        ..history
    }
}

/// The hour that starts with `hour` has the statement again.
fn back(before: &History, hour: i64) -> History {
    History {
        lifecycle: DiagnosticLifecycle::Active,
        recovery: None,
        recurrence: before.returned(&at(hour)),
        last_seen_at: at(hour + 1),
        latest: seen_in(hour),
        ..before.clone()
    }
}

fn pauses(history: &History) -> (u32, Vec<StatementPause>) {
    let returned = history.recurrence.as_ref().and_then(Recurrence::statement).unwrap();
    assert!(history.recurrence.as_ref().unwrap().is_valid());
    (returned.times, returned.pauses.clone())
}

#[test]
fn each_pause_is_counted_and_the_last_ones_are_kept() {
    let mut history = back(&over(open()), 6);
    assert_eq!(pauses(&history), (1, vec![StatementPause { from: at(1), until: at(6) }]));
    assert_eq!(history.came_back_at(), Some(&at(6)));
    for times in 2..=10 {
        history = back(&over(history), i64::from(times) * 6);
        let (counted, kept) = pauses(&history);
        assert_eq!((counted, kept.len()), (times, MAX_PAUSES.min(times as usize)));
        assert_eq!(kept.last().unwrap().until, at(i64::from(times) * 6));
    }
}

#[test]
fn the_final_numbers_of_an_hour_can_come_later_and_never_go() {
    let with = |own| {
        let work = HeavyWork {
            measure: HeavyMeasure::Elapsed,
            own,
            whole: 4_000,
            extent: WorkExtent::Exact,
            highest_before: 0,
            hours_read: 24,
            last: None,
            is_unusual: true,
        };
        History { whole_hour: vec![work], ..open() }
    };
    assert_eq!(open().check_successor(&with(400)), Ok(()));
    assert_eq!(with(400).check_successor(&with(500)), Ok(()), "its end was read again");
    assert_eq!(with(400).check_successor(&open()), Err(TransitionViolation::WholeHour));
}

#[test]
fn it_comes_back_only_after_the_quiet_hours() {
    let ended = over(open());
    assert!(ended.returned(&at(4)).is_some());
    assert!(ended.returned(&at(3)).is_none(), "this is one of the hours that ended it");
    assert!(open().returned(&at(6)).is_none(), "it isn't over");
    let uncertain = History { lifecycle: DiagnosticLifecycle::Uncertain, ..open() };
    assert!(uncertain.quiet_hours().is_none() && uncertain.returned(&at(6)).is_none());
}

#[test]
fn an_incident_that_is_over_goes_on_only_as_the_same_one_with_its_pause() {
    let ended = over(open());
    let next = back(&ended, 6);
    assert_eq!(ended.check_successor(&next), Ok(()));
    let refused = |next: History| ended.check_successor(&next).unwrap_err();
    assert_eq!(refused(History { recurrence: None, ..next.clone() }), TransitionViolation::Recurrence);
    assert_eq!(
        refused(History { recurrence: ended.returned(&at(5)), ..back(&ended, 3) }),
        TransitionViolation::Recurrence
    );
    assert_eq!(refused(History { first_seen_at: at(2), ..next.clone() }), TransitionViolation::FirstSeen);
    assert_eq!(refused(History { id: digest("other"), ..next.clone() }), TransitionViolation::EpisodeId);
    assert_eq!(refused(History { latest: ended.latest.clone(), ..next.clone() }), TransitionViolation::LastSeen);

    // Without quiet hours, "over" is final.
    let gone = DiagnosticRecoveryProof::CompleteScope { capture: ended.recovery.as_ref().unwrap().capture().clone() };
    let final_end = History { recovery: Some(gone), ..ended.clone() };
    let reopened = History { recurrence: None, ..next.clone() };
    assert_eq!(final_end.check_successor(&reopened), Err(TransitionViolation::Recovery));
    assert_eq!(final_end.check_successor(&next), Err(TransitionViolation::Recurrence));

    // An incident that is open can't get a pause, and one that came back can't lose it.
    assert_eq!(open().check_successor(&next), Err(TransitionViolation::Recurrence));
    assert_eq!(
        next.check_successor(&History { recurrence: None, ..next.clone() }),
        Err(TransitionViolation::Recurrence)
    );
    assert_eq!(next.check_successor(&over(next.clone())), Ok(()));
}

#[test]
fn it_can_come_back_for_two_days() {
    let ended = over(open());
    assert!(!ended.is_over_for_good(&at(4 + HOURS_TO_COME_BACK)));
    assert!(ended.is_over_for_good(&at(5 + HOURS_TO_COME_BACK)));
    assert!(!open().is_over_for_good(&at(500)), "it's open");

    // One that nobody could follow has its place for as long as a new incident can name it.
    let not_followed = NotFollowed { rule: None, since: at(4) };
    let ended = History { lifecycle: DiagnosticLifecycle::NotFollowed, not_followed: Some(not_followed), ..open() };
    assert_eq!(ended.ended_but_kept(), Some(at(4)));
    assert!(!ended.is_over_for_good(&at(4 + HOURS_TO_NAME_THE_EARLIER)));
    assert!(ended.is_over_for_good(&at(5 + HOURS_TO_NAME_THE_EARLIER)));
    let earlier = ended.as_earlier(&at(4 + HOURS_TO_NAME_THE_EARLIER)).unwrap();
    assert!(ended.is_named_by(&earlier) && !open().is_named_by(&earlier));
    let since = EarlierIncident { ended_at: at(3), ..earlier.clone() };
    assert!(!ended.is_named_by(&since) && !ended.is_named_by(&EarlierIncident { id: digest("another"), ..earlier }));
    assert_eq!((ended.as_earlier(&at(5 + HOURS_TO_NAME_THE_EARLIER)), open().as_earlier(&at(1))), (None, None));

    // The same goes for one whose end no read could show. If nobody reads its database, no new one follows it soon.
    let missed = |until| Some(UnseenEnd { since: at(2), until, why: ReadLacks::Part });
    let lost = |unseen_end| History { lifecycle: DiagnosticLifecycle::NoLongerObserved, unseen_end, ..open() };
    let earlier = lost(missed(Some(at(4)))).as_earlier(&at(4 + HOURS_TO_NAME_THE_EARLIER)).unwrap();
    assert_eq!((earlier.lifecycle, &earlier.ended_at), (DiagnosticLifecycle::NoLongerObserved, &at(4)));
    assert!(lost(missed(Some(at(4)))).is_named_by(&earlier) && !ended.is_named_by(&earlier));
    assert_eq!((lost(None).as_earlier(&at(5)), lost(None).ended_but_kept()), (None, None));
    let uncertain = History { lifecycle: DiagnosticLifecycle::Uncertain, unseen_end: missed(None), ..open() };
    assert_eq!((uncertain.as_earlier(&at(5)), uncertain.ended_but_kept()), (None, None), "it goes on");
}

#[test]
fn an_incident_never_forgets_which_other_one_follows_the_same_lock() {
    let link = |name: &str, known_by| Some(CaseLink { id: digest(name), first_seen_at: at(1), known_by });
    let with = |goes_on_in| History { goes_on_in, last_seen_at: at(2), latest: seen_in(1), ..open() };
    let known = with(link("other", KnownBy::Count));
    assert!(open().has_valid_ids() && known.has_valid_ids());
    assert!(!with(link("incident", KnownBy::Name)).has_valid_ids(), "that is itself");
    assert!(!History { id: "incident".into(), ..open() }.has_valid_ids());
    assert_eq!(open().check_successor(&known), Ok(()));
    let after =
        |goes_on_in| known.check_successor(&History { last_seen_at: at(3), latest: seen_in(2), ..with(goes_on_in) });
    assert_eq!((after(link("other", KnownBy::Count)), after(link("other", KnownBy::Name))), (Ok(()), Ok(())));
    assert_eq!(after(None), Err(TransitionViolation::GoesOnIn));
}

#[test]
fn only_an_incident_that_ended_with_quiet_hours_stays_in_the_checkpoint() {
    let ended = over(open());
    assert!(ended.quiet_hours().is_some());
    let gone = DiagnosticRecoveryProof::CompleteScope { capture: ended.recovery.as_ref().unwrap().capture().clone() };
    assert!(History { recovery: Some(gone), ..ended }.quiet_hours().is_none());
}

fn ended(number: usize) -> EndedStatement {
    EndedStatement {
        id: digest(&format!("incident {number}")),
        scope: digest("scope"),
        statement: StatementId::HashOnly { hash: "0A".into(), schema: None },
        last_seen_at: at(1),
    }
}

#[test]
fn the_last_statements_are_remembered_once_each() {
    let mut all = Vec::new();
    (0..=MAX_ENDED_STATEMENTS).for_each(|number| remember(&mut all, ended(number)));
    assert_eq!((all.len(), &all[0]), (MAX_ENDED_STATEMENTS, &ended(1)), "the oldest one is gone");
    remember(&mut all, EndedStatement { last_seen_at: at(9), ..ended(1) });
    assert_eq!((all.len(), &all[0]), (MAX_ENDED_STATEMENTS, &ended(2)));
    assert_eq!(all.last().unwrap().last_seen_at, at(9));
    assert!(are_valid(&all));
    all.push(ended(99));
    assert!(!are_valid(&all), "one too many");
    assert!(!are_valid(&[EndedStatement { id: "incident".into(), ..ended(1) }]));
}

#[test]
fn a_record_that_contradicts_itself_is_refused() {
    let one = StatementPause { from: at(1), until: at(6) };
    let two = StatementPause { from: at(8), until: at(12) };
    let valid = |times, pauses: &[&StatementPause], earlier| {
        let pauses = pauses.iter().map(|pause| (*pause).clone()).collect();
        Recurrence::Statement(StatementRecurrence { times, pauses, earlier }).is_valid()
    };
    assert!(valid(2, &[&one, &two], None) && valid(0, &[], Some(ended(1))));
    assert!(!valid(0, &[], None), "it says nothing");
    assert!(!valid(1, &[&one, &two], None) && !valid(3, &[&one, &two], None), "another number of pauses");
    assert!(!valid(2, &[&two, &one], None), "the wrong order");
    assert!(!valid(1, &[&StatementPause { from: at(6), until: at(6) }], None), "no time at all");
    assert!(!valid(0, &[], Some(EndedStatement { scope: "scope".into(), ..ended(1) })));
}
