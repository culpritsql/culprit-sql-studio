//! What a recorded history says, and which saved entry belongs to which recorded revision.
use super::*;
use IncidentHistoryProvenance::{AuthenticatedCapture, ImportedArtifact, PublishedRow};
use culprit_model::{
    ComponentVersion, ErrorCode, LimitedResource, MeasurementScope,
    analysis_provenance::AnalysisOrigin,
    coverage::MissingRight,
    derived_diagnosis::{DerivedDisplayContext, DerivedOutputCoverage, DerivedOutputCoverageSet},
    error::PressureReading,
    plan::digest,
};
use culprit_protocol::{
    DiagnosticRecoveryProof, TelemetryStream,
    blocking::{CaseLink, KnownBy},
    collector_fleet::DiagnosticAttemptReceipt,
    diagnostic_revision::{
        DiagnosticInvestigationEvent, Moment, Moments, NotFollowed, ReadLacks, TroubleOf, UnseenEnd,
    },
};
use episode::{Published, Question, Report, Waits, after, at, opened, opened_as, published, reference, waiting_in};

mod episode;

type Change<'a> = &'a dyn Fn(&mut IncidentHistoryEntry);

/// The receipt of the row that holds this revision.
fn receipt(key: &str) -> DiagnosticEvidenceRef {
    let key = NativeRecordIdentity::Operational { source: DIAGNOSTICS_SOURCE.into(), key: key.into() };
    reference("history", TelemetryStream::OperationalSamples, key)
}

fn imported(revision: &episode::Revision, complete: bool) -> IncidentHistoryReport {
    explain(&[HistoryRevision { revision, original: None }], ImportedArtifact, complete).unwrap()
}

fn description() -> DerivedDiagnosisDescription {
    DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer: ComponentVersion { component: "analyzer".into(), version: None, revision: None },
        rules_version: "1".into(),
        language: "en".into(),
        display: DerivedDisplayContext { connection_alias: "orders".into(), environment: None, database_name: None },
        recorded_at: at(5).to_string(),
        observed_from: at(0).to_string(),
        observed_until: at(1).to_string(),
        judged_read_from: at(0).to_string(),
        judged_read_until: at(1).to_string(),
        inputs: Vec::new(),
        origin: AnalysisOrigin::Collected,
        input_read_complete: true,
        counts: Default::default(),
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::Evaluated,
            changes: DerivedOutputCoverage::Evaluated,
        },
        finding_evaluations: Default::default(),
        change_evaluations: Vec::new(),
        context_issues: Vec::new(),
        left_out: None,
    }
}

/// The wait after somebody asked why, and got a capture as the answer.
fn investigated(outcome: DiagnosticInvestigationOutcome) -> episode::Revision {
    let before = opened();
    let answer = waiting_in("answer").capture_ref();
    let event = DiagnosticInvestigationEvent {
        intent: Box::new(Question::new("why-it-waits")),
        attempt: Some(DiagnosticAttemptReceipt {
            capture: answer.capture.clone(),
            manifest_sha256: Some(answer.manifest_sha256.clone()),
        }),
        source_work: SourceWorkState::Quiescent,
        outcome,
    };
    let next = before.episode.clone();
    DiagnosticRevision::with_investigation(&before.episode, next, event, at(3).as_str()).unwrap().unwrap()
}

fn captured() -> DiagnosticInvestigationOutcome {
    DiagnosticInvestigationOutcome::Captured { capture: waiting_in("answer").capture_ref(), found: None }
}

/// What the collector saved with its analysis of this revision. It never has the one before at hand.
fn saved(revision: &episode::Revision) -> IncidentHistoryEntry {
    let original = receipt(&revision.id);
    let item = HistoryRevision { revision, original: Some(&original) };
    explain(&[item], AuthenticatedCapture, true).unwrap().entries.remove(0)
}

fn matches(copy: &Published, original: &DiagnosticEvidenceRef, entry: &IncidentHistoryEntry) -> bool {
    let nothing = NativeLinks { baselines: Vec::new(), replication: None, reused: Vec::new(), followups: Vec::new() };
    matches_recorded_entry(copy, original, nothing, entry, &description()).unwrap()
}

/// Every recorded field has to agree with the revision's public copy. One that differs belongs to another revision.
#[test]
fn a_saved_entry_belongs_to_one_revision() {
    let revision = investigated(captured());
    let original = receipt(&revision.id);
    let entry = || saved(&revision);
    let copy = published(&revision);
    assert!(matches(&copy, &original, &entry()));
    let other = digest(b"other");
    let once = Moment::at(&at(0));
    let over_at_once =
        Moments { times: 1, first: once.clone(), last: once, has_gap: false, read_back_to: None, before: None };
    let changes: [(&str, Change); 25] = [
        ("original", &|entry| entry.original = None),
        ("controller", &|entry| entry.controller_version += 1),
        ("revision ID", &|entry| entry.revision_id.clone_from(&other)),
        ("episode", &|entry| entry.episode_id.clone_from(&other)),
        ("target", &|entry| entry.target_id.clone_from(&other)),
        ("target scope", &|entry| entry.target_scope = MeasurementScope::Cluster),
        ("whose trouble", &|entry| entry.trouble_of = TroubleOf::Server),
        ("scope ID", &|entry| entry.scope_id.clone_from(&other)),
        ("source", &|entry| entry.source = "waits".into()),
        ("scope", &|entry| entry.scope = MeasurementScope::Server),
        ("revision", &|entry| entry.revision = entry.revision.checked_next().unwrap()),
        ("previous revision", &|entry| entry.previous_revision = None),
        ("lifecycle", &|entry| entry.lifecycle = DiagnosticLifecycle::Resolved),
        ("analysis", &|entry| entry.analysis = DiagnosticAnalysisStatus::Analyzed),
        ("issue", &|entry| entry.issue = Some(DiagnosticAnalysisIssue::Capacity)),
        ("moments", &|entry| entry.moments = Some(over_at_once.clone())),
        ("first seen", &|entry| entry.first_seen_at = at(9)),
        ("last seen", &|entry| entry.last_seen_at = at(9)),
        ("where it goes on", &|entry| {
            let (id, first_seen_at) = ("another".into(), at(0));
            entry.goes_on_in = Some(CaseLink { id, first_seen_at, known_by: KnownBy::Server });
        }),
        ("recorded", &|entry| entry.recorded_at = at(9)),
        ("inputs", &|entry| entry.input_references += 1),
        ("recipe", &|entry| entry.followup_recipe = None),
        ("recipe version", &|entry| entry.followup_recipe_version = Some(1)),
        ("evidence", &|entry| entry.evidence.clear()),
        ("evidence order", &|entry| entry.evidence.reverse()),
    ];
    for (field, change) in changes {
        let mut changed = entry();
        change(&mut changed);
        assert!(!matches(&copy, &original, &changed), "{field}");
    }
}

/// The same from the other side: a public copy that says anything else doesn't get this analysis.
#[test]
fn a_public_copy_that_differs_has_no_analysis_of_its_original() {
    let revision = investigated(captured());
    let (original, entry) = (receipt(&revision.id), saved(&revision));
    type Change<'c> = &'c dyn Fn(&mut Published);
    let changes: [(&str, Change<'_>); 15] = [
        ("controller", &|copy| copy.controller_version += 1),
        ("revision ID", &|copy| copy.id = digest(b"other")),
        ("revision", &|copy| copy.episode.revision = copy.episode.revision.checked_next().unwrap()),
        ("previous step", &|copy| copy.previous_revision = None),
        ("previous revision", &|copy| copy.episode.told.previous = copy.episode.revision.checked_next()),
        ("lifecycle", &|copy| copy.episode.lifecycle = DiagnosticLifecycle::Resolved),
        ("analysis", &|copy| copy.episode.analysis = DiagnosticAnalysisStatus::Analyzed),
        ("issue", &|copy| copy.episode.issue = Some(DiagnosticAnalysisIssue::Capacity)),
        ("first seen", &|copy| copy.episode.first_seen_at = at(9)),
        ("last seen", &|copy| copy.episode.last_seen_at = at(9)),
        ("both times", &|copy| (copy.episode.first_seen_at, copy.episode.last_seen_at) = (at(9), at(9))),
        ("analysis time", &|copy| copy.analyzed_at = at(9)),
        ("evidence", &|copy| {
            let (known, other) = (copy.episode.first.clone(), waiting_in("another"));
            let named = copy.inputs.iter_mut().chain([&mut copy.episode.first, &mut copy.episode.latest]);
            named.filter(|one| **one == known).for_each(|one| one.clone_from(&other));
        }),
        ("recipe", &|copy| copy.investigation.as_mut().unwrap().lineage.recipe_id = "another".into()),
        ("recipe version", &|copy| copy.investigation.as_mut().unwrap().lineage.recipe_version += 1),
    ];
    for (field, change) in changes {
        let mut copy = published(&revision);
        change(&mut copy);
        assert!(!matches(&copy, &original, &entry), "{field}");
    }
    assert!(!matches(&published(&revision), &receipt(&digest(b"other")), &entry), "a receipt of another revision");
}

/// The saved sentences stay as they are. Only whether the revision before is here too depends on what was read now.
#[test]
fn a_history_from_the_archive_keeps_the_saved_words_and_knows_which_revisions_are_here() {
    let first = opened();
    let next = after(&first, |history| history.lifecycle = DiagnosticLifecycle::Uncertain);
    let entries = [saved(&next), saved(&first)];
    let missing = ReportText::from(without_predecessor());
    let misses = |entry: &IncidentHistoryEntry| entry.reasons.contains(&missing);
    assert!(misses(&entries[0]) && !misses(&entries[1]));

    let whole = recorded(entries.iter(), PublishedRow, true).unwrap();
    assert_eq!(whole.entries.iter().map(|entry| entry.revision.get()).collect::<Vec<_>>(), [1, 2]);
    assert!(whole.entries.iter().all(|entry| entry.predecessor_selected && !misses(entry)));
    assert_eq!((&whole.entries[1].title, &whole.entries[1].phase), (&entries[0].title, &entries[0].phase));
    assert_eq!(whole.source_state, Some(SourceState::Collected));

    let part = recorded(entries[..1].iter(), PublishedRow, false).unwrap();
    assert_eq!(part.entries, entries[..1]);
    assert_eq!(part.source_state, Some(SourceState::Partial));
}

/// Each analysis repeats the general limits. Whoever reads the history looks for what changed.
#[test]
fn a_revision_in_the_history_of_an_archive_says_only_what_the_one_before_it_did_not() {
    let revisions = {
        let first = opened();
        let second = after(&first, |history| history.lifecycle = DiagnosticLifecycle::Uncertain);
        let third = after(&second, |history| history.lifecycle = DiagnosticLifecycle::Active);
        [first, second, third]
    };
    let said = |revision, words: &[&str]| {
        let reasons = words.iter().map(|word| ReportText::from(Message::from(*word)));
        IncidentHistoryEntry { reasons: reasons.collect(), ..saved(revision) }
    };
    let entries = [
        said(&revisions[0], &["one read", "no answer yet"]),
        said(&revisions[1], &["one read", "answered"]),
        said(&revisions[2], &["one read", "no answer yet"]),
    ];
    let shown = |entries: &[IncidentHistoryEntry]| {
        let history = recorded(entries.iter(), PublishedRow, true).unwrap();
        let is_shortened = history.limitations.contains(&t!("view.incident_history.limit.repeated"));
        let words = |entry: IncidentHistoryEntry| entry.reasons.iter().map(ToString::to_string).collect::<Vec<_>>();
        (history.entries.into_iter().map(words).collect::<Vec<_>>(), is_shortened)
    };
    let news = vec![vec!["one read", "no answer yet"], vec!["answered"], vec!["no answer yet"]];
    assert_eq!(shown(&entries), (news.into_iter().map(owned).collect(), true));

    // The one before it isn't here, so nobody could look it up there.
    let [first, second, third] = entries;
    let (words, is_shortened) = shown(&[first.clone(), third]);
    assert!(words[1].starts_with(&owned(vec!["one read", "no answer yet"])), "{words:?}");
    assert!(!is_shortened);

    let another_version = IncidentHistoryEntry { controller_version: first.controller_version + 1, ..second };
    let (words, is_shortened) = shown(&[first.clone(), another_version]);
    assert!(words[1].starts_with(&owned(vec!["one read", "answered"])), "{words:?}");
    assert!(!is_shortened, "another version of the rules told of the one before");

    let mut other = first.clone();
    other.episode_id = digest(b"another incident");
    let both = vec![owned(vec!["one read", "no answer yet"]); 2];
    assert_eq!(shown(&[first, other]), (both, false), "another incident is no predecessor");
}

fn owned(words: Vec<&str>) -> Vec<String> {
    words.into_iter().map(str::to_owned).collect()
}

/// Nobody may read "authenticated" about an original that nobody opened.
#[test]
fn a_history_says_what_proves_it() {
    let entries = [saved(&opened())];
    let limits = |provenance| recorded(entries.iter(), provenance, true).unwrap().limitations;
    let public = limits(PublishedRow);
    assert!(public.contains(&t!("view.incident_history.limit.published")), "{public:?}");
    assert!(!public.iter().any(|limit| limit.contains("authenticated")), "{public:?}");
    assert!(limits(AuthenticatedCapture).contains(&t!("view.incident_history.limit.authenticated")));
}

/// The receipt has to name this very revision in the collector's own source.
#[test]
fn a_receipt_vouches_for_one_revision() {
    let revision = opened();
    let accepted = |original: Option<&DiagnosticEvidenceRef>, provenance| {
        explain(&[HistoryRevision { revision: &revision, original }], provenance, true).is_ok()
    };
    let good = receipt(&revision.id);
    assert_eq!([accepted(Some(&good), AuthenticatedCapture), accepted(None, AuthenticatedCapture)], [true, false]);
    assert_eq!([accepted(None, ImportedArtifact), accepted(Some(&good), ImportedArtifact)], [true, false]);
    let elsewhere = NativeRecordIdentity::Operational { source: "waits".into(), key: revision.id.clone() };
    let mut damaged = good.clone();
    damaged.record_id = "none".into();
    for bad in [
        receipt(&digest(b"another")),
        reference("history", TelemetryStream::OperationalSamples, elsewhere),
        waiting_in("history"),
        damaged,
    ] {
        assert!(!accepted(Some(&bad), AuthenticatedCapture), "{bad:?}");
    }
    let mut changed = revision.clone();
    changed.controller_version += 1;
    let item = HistoryRevision { revision: &changed, original: None };
    assert!(explain(&[item], ImportedArtifact, true).is_err(), "its ID no longer covers what it says");
}

#[test]
fn a_part_of_a_history_says_so() {
    let partial = t!("view.incident_history.limit.partial");
    let revision = opened();
    let original = receipt(&revision.id);
    let read = |complete| {
        let item = HistoryRevision { revision: &revision, original: Some(&original) };
        let report = explain(&[item], AuthenticatedCapture, complete).unwrap();
        (report.source_state, report.limitations.contains(&partial))
    };
    assert_eq!(read(true), (Some(SourceState::Collected), false));
    assert_eq!(read(false), (Some(SourceState::Partial), true));
    assert_eq!(imported(&revision, true).source_state, None);
}

/// What happened next is asked for only while the analysis hasn't answered it.
#[test]
fn the_next_step_depends_on_the_analysis() {
    let next = |analysis| {
        let revision = after(&opened(), |history| {
            history.analysis = analysis;
            history.latest = waiting_in("second");
            history.last_seen_at = at(1);
        });
        imported(&revision, true).entries[0].next_step.to_string()
    };
    assert_eq!(next(DiagnosticAnalysisStatus::Analyzed), t!("view.incident_history.next.analyzed"));
    assert_eq!(next(DiagnosticAnalysisStatus::Partial), t!("view.incident_history.next.incomplete"));
    assert_eq!(next(DiagnosticAnalysisStatus::Recorded), t!("view.incident_history.next.recorded"));
}

/// Each reason is only said of a revision that has it.
#[test]
fn an_entry_gives_the_reasons_it_has() {
    let reasons = |revision: &episode::Revision| {
        let entry = imported(revision, true).entries.remove(0);
        entry.reasons.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let said = |reasons: &[String], reason: String| reasons.contains(&reason);
    let retained = || t!("view.incident_history.analysis_retained");
    let earlier = || t!("view.incident_history.limit.prior_attempt");
    let predecessor = || t!("view.incident_history.limit.predecessor");
    let first = opened();
    assert!(reasons(&first).is_empty());

    let reported = after(&first, |history| history.report = Some(Report(waiting_in("report"))));
    let told = reasons(&reported);
    assert!(said(&told, retained()) && said(&told, predecessor()) && !said(&told, earlier()));

    let asked = investigated(captured());
    assert!(!said(&reasons(&asked), earlier()) && !said(&reasons(&asked), retained()));
    let later = after(&asked, |history| history.lifecycle = DiagnosticLifecycle::Uncertain);
    assert!(said(&reasons(&later), earlier()), "an earlier revision holds the attempt");
}

/// Nobody saw this trouble end, so no sentence may say that it is over.
#[test]
fn an_incident_that_nobody_observes_says_when_it_was_last_seen_and_not_that_it_is_over() {
    let told = |revision: &episode::Revision| {
        let entry = imported(revision, true).entries.remove(0);
        let last = MessageValue::Timestamp(entry.last_seen_at.to_string());
        let reason = message!("view.incident_history.no_longer_observed", last = last);
        (entry.phase.to_string(), entry.reasons.contains(&reason.into()))
    };
    let now = |lifecycle| after(&opened(), |history| history.lifecycle = lifecycle);
    let (phase, says_why) = told(&now(DiagnosticLifecycle::NoLongerObserved));
    let expected = "Culprit doesn't look for it any more, so nobody knows whether the trouble is over.";
    assert!(phase.starts_with(expected) && says_why, "{phase}");
    for other in [opened(), now(DiagnosticLifecycle::Uncertain)] {
        assert!(!told(&other).1, "{other:?}");
    }
}

/// This end is Culprit's own fault, so whoever reads it learns the rule and not that the trouble is over.
#[test]
fn an_incident_that_nobody_follows_names_the_rule_and_not_that_it_is_over() {
    let ended = NotFollowed { rule: Some("diagnostic.history.groups".into()), since: opened().analyzed_at };
    let revision = after(&opened(), |history| {
        history.lifecycle = DiagnosticLifecycle::NotFollowed;
        history.not_followed = Some(ended.clone());
    });
    let entry = imported(&revision, true).entries.remove(0);
    let expected = "Culprit doesn't follow it any more, so nobody knows whether the trouble is over.";
    assert!(entry.phase.to_string().starts_with(expected), "{}", entry.phase);
    assert!(entry.reasons.iter().any(|reason| reason.to_string().contains("(rule diagnostic.history.groups)")));
}

/// Without the reason, a person would only read that it's uncertain, or that nobody looks for it any more.
#[test]
fn an_incident_whose_end_no_read_can_show_says_why_and_what_follows() {
    let reasons = |lifecycle, unseen: Option<UnseenEnd>| {
        let revision = after(&opened(), |history| {
            history.lifecycle = lifecycle;
            history.unseen_end = unseen;
        });
        imported(&revision, true).entries.remove(0).reasons.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let missed = |until, why: &ReadLacks| Some(UnseenEnd { since: at(1), until, why: why.clone() });
    let named = MissingRight::Named { rights: vec!["PROCESS".into()] };
    for (why, begins) in [
        (ReadLacks::Limit { taken: 500 }, "The last read stopped at its limit after 500 sessions"),
        (
            ReadLacks::Right { right: named },
            "The login can't read everything that this incident needs, because it lacks PROCESS.",
        ),
        (ReadLacks::Right { right: MissingRight::NotKnown }, "The last read can't say that it saw everything"),
        (ReadLacks::Part, "The last read can't say that it saw everything"),
        (ReadLacks::Row, "The last read no longer lists what this incident is about."),
        (ReadLacks::Comparison, "The last two reads don't show the trouble any more"),
    ] {
        for (lifecycle, until, follows) in [
            (DiagnosticLifecycle::Uncertain, None, "for 1 h, the incident ends without an answer."),
            (DiagnosticLifecycle::NoLongerObserved, Some(at(5)), "So Culprit ended this incident"),
        ] {
            let said = reasons(lifecycle, missed(until, &why));
            assert_eq!(said.iter().filter(|reason| reason.starts_with(begins)).count(), 1, "{begins}: {said:?}");
            assert_eq!(said.iter().filter(|reason| reason.contains(follows)).count(), 1, "{follows}: {said:?}");
            assert!(said.iter().all(|reason| !reason.contains("doesn't read this database")), "it does: {said:?}");
        }
    }
    let is_unknown = |reason: &String| reason.contains("nobody knows whether");
    assert!(!reasons(DiagnosticLifecycle::Uncertain, None).iter().any(is_unknown));
    let unread = reasons(DiagnosticLifecycle::NoLongerObserved, None);
    assert!(unread.iter().any(|reason| reason.contains("Culprit doesn't read this database any more")), "{unread:?}");
}

/// "Over" would be a guess, and "Culprit doesn't read this database" would be wrong.
#[test]
fn an_incident_whose_server_nobody_reads_says_that_another_one_answers() {
    let revision = after(&opened(), |history| {
        history.lifecycle = DiagnosticLifecycle::NoLongerObserved;
        history.unseen_end = Some(UnseenEnd { since: at(1), until: Some(at(5)), why: ReadLacks::OtherServer });
    });
    let entry = imported(&revision, true).entries.remove(0);
    let said = entry.reasons.iter().map(ToString::to_string).collect::<Vec<_>>();
    let has = |words: &str| said.iter().filter(|reason| reason.contains(words)).count();
    assert_eq!(
        has("Another server answers for this database now, and nothing proves that it took over"),
        1,
        "{said:?}"
    );
    assert_eq!(has("nobody knows whether the trouble is over"), 1, "{said:?}");
    assert_eq!(has("Culprit doesn't read this database any more"), 0, "{said:?}");
}

/// An engine can know what it means that its server no longer lists the subject. No other reason has to do with that.
#[test]
fn an_engine_explains_a_row_that_its_server_no_longer_lists() {
    let known = message!("view.incident_history.no_longer_observed", last = "the engine's own words");
    let said = |why| {
        let revision = after(&opened_as(Waits { unlisted: vec![known.clone()] }), |history| {
            history.lifecycle = DiagnosticLifecycle::Uncertain;
            history.unseen_end = Some(UnseenEnd { since: at(1), until: None, why });
        });
        let reasons = imported(&revision, true).entries.remove(0).reasons;
        let begins = |words: &str| reasons.iter().any(|reason| reason.to_string().starts_with(words));
        assert!(begins("The trouble was last seen at"), "{reasons:?}");
        (reasons.contains(&known.clone().into()), begins("The last read no longer lists"))
    };
    assert_eq!(said(ReadLacks::Row), (true, false));
    assert_eq!(said(ReadLacks::Part), (false, false));
}

/// A refused question names the right that it needs. A failure of any other kind doesn't.
#[test]
fn a_question_that_the_login_may_not_ask_names_the_missing_right() {
    let named = |code| {
        let issue = DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped: None };
        let revision = investigated(DiagnosticInvestigationOutcome::Stopped { issue });
        let entry = imported(&revision, true).entries.remove(0);
        entry.reasons.iter().filter(|reason| **reason == episode::missing_right().render()).count()
    };
    assert_eq!(named(ErrorCode::PermissionDenied), 1);
    assert_eq!(named(ErrorCode::Timeout), 0);
    let captured = imported(&investigated(captured()), true).entries.remove(0);
    assert!(captured.reasons.iter().all(|reason| *reason != episode::missing_right().render()));
}

/// All evidence of a wait is listed: its first and latest sight, the worst, the recovery, the analysis and the answer.
#[test]
fn an_entry_lists_its_evidence() {
    let labels = |revision: &episode::Revision| {
        let entry = imported(revision, true).entries.remove(0);
        entry.evidence.iter().map(|evidence| evidence.label.to_string()).collect::<Vec<_>>()
    };
    let both = [t!("view.incident_history.evidence.first"), t!("view.incident_history.evidence.latest")];
    assert_eq!(labels(&opened()), both);
    let full = after(&opened(), |history| {
        history.peak = Some(waiting_in("peak"));
        history.report = Some(Report(waiting_in("report")));
        history.recovery =
            Some(DiagnosticRecoveryProof::CompleteScope { capture: waiting_in("recovered").capture_ref() });
        history.lifecycle = DiagnosticLifecycle::Resolved;
    });
    let rest = [
        t!("view.incident_history.evidence.peak"),
        t!("view.incident_history.evidence.recovery"),
        t!("view.incident_history.evidence.analysis"),
    ];
    assert_eq!(labels(&full), [&both[..], &rest[..]].concat());
    let answered = labels(&investigated(captured()));
    assert_eq!(answered.last(), Some(&t!("view.incident_history.evidence.attempt")));
    let stopped = DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::Capacity };
    assert_eq!(labels(&investigated(stopped)), both);
}

#[test]
fn every_missing_part_of_an_identity_has_its_own_sentence() {
    let sentences = [
        (MissingIdentity::Epoch, "The start time of the server was not recorded."),
        (MissingIdentity::Member, "The server that answered could not be identified."),
        (MissingIdentity::Role, "It was not recorded whether the database was writable or a readable copy."),
        (MissingIdentity::Original, "The saved session row that this question needs was missing."),
        (MissingIdentity::Session, "The session could not be told apart from a later one with the same ID."),
        (MissingIdentity::Database, "The request could not be tied to this database."),
        (MissingIdentity::Statement, "No active statement was recorded for the request."),
        (MissingIdentity::Wait, "The wait that this question is about was not recorded."),
        (MissingIdentity::Holder, "The request that held the page could not be identified."),
    ];
    for (part, sentence) in sentences {
        assert_eq!(issue_message(&DiagnosticAnalysisIssue::MissingNativeIdentity { part }).render(), sentence);
    }
}

#[test]
fn a_question_that_waits_for_its_turn_does_not_read_as_missing_evidence() {
    assert_eq!(issue_message(&DiagnosticAnalysisIssue::Queued).render(), "This follow-up has no answer yet.");
    assert_eq!(
        issue_message(&DiagnosticAnalysisIssue::NoGapBetweenPolls).render(),
        "The follow-up is still waiting. There is no gap between the collector's polls that is long enough for it."
    );
    let databases = ["orders", "billing"].map(str::to_owned);
    assert_eq!(
        issue_message(&DiagnosticAnalysisIssue::PoolRests { since: "2026-01-05T10:00:00Z".into(), databases }).render(),
        "The follow-up is waiting. Nothing has been read from the pool of this database since 2026-01-05T10:00:00Z, \
         because orders and billing gave no answer. One database of the pool is asked first, and the others follow when \
         it answers."
    );
}

#[test]
fn a_question_that_nobody_asked_says_why_in_plain_words() {
    use DiagnosticAnalysisIssue as Issue;
    let sentences = [
        (
            Issue::CostUnqualified,
            "This question was not asked. Its cost is not approved for this server within the limits of the schedule.",
        ),
        (
            Issue::PolicyChanged,
            "The collection settings or the version of the collector changed after this incident was recorded, so its \
             question was no longer asked.",
        ),
        (
            Issue::SourceChanged,
            "The server that this incident came from no longer answered on its connection. It had restarted, its role had \
             changed, or the connection led to another server.",
        ),
        (Issue::Unsupported, "This server or this version of the collector does not support the question."),
        (
            Issue::EvidenceUnavailable,
            "The original sample that this question needs was no longer stored or could not be read.",
        ),
        (
            Issue::ConnectionUnproven,
            "This question was not asked. Nothing on the collector's own disk shows that this connection recorded the \
             original sample, as after the loss of that disk. The collector asks as soon as a new poll sees the same \
             again.",
        ),
        (
            Issue::NoRoute,
            "This question was not asked. None of the saved connections has reached the server or the database of this \
             incident since it was last seen. The collector asks as soon as one does.",
        ),
        (Issue::AskedByAnother, "This question was not asked here. The incident in which this one goes on asks it."),
    ];
    for (issue, sentence) in sentences {
        assert_eq!(issue_message(&issue).render(), sentence);
    }
}

#[test]
fn a_question_that_the_load_stopped_says_so_and_what_happens_next() {
    let said = |stopped| issue_message(&DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped }).render();
    assert_eq!(
        said(Some(CollectionStop::Pressure)),
        "The server was too busy for this follow-up, so it wasn't sent. Culprit asks again when the server has room."
    );
    assert_eq!(
        said(Some(CollectionStop::PressureUnavailable)),
        "Culprit couldn't measure how busy the server was, so it didn't send this follow-up. It asks again later."
    );
    assert_eq!(
        said(Some(CollectionStop::CancellationUnconfirmed)),
        "This follow-up was cut off, and the server hasn't confirmed that it stopped. Until it has, Culprit reads \
         nothing more there."
    );
    assert_eq!(said(Some(CollectionStop::TimedOut)), "This follow-up ran out of time before it had everything.");
    assert_eq!(said(None), "The source was unavailable.");
}

#[test]
fn a_question_that_a_measured_load_put_off_names_the_number_and_the_limit() {
    let unknown = PressureReading::without_sample(MeasurementScope::Server, None);
    let busy = PressureReading {
        resource: Some(LimitedResource::Cpu),
        metric: Some("avg_instance_cpu_percent".into()),
        value: Some(92.4),
        limit: Some(80.0),
        sample_age_seconds: Some(12),
        ..unknown.clone()
    };
    let short = PressureReading {
        resource: Some(LimitedResource::ServerMemory),
        metric: Some("system_memory_low".into()),
        value: Some(1.0),
        sample_age_seconds: Some(0),
        ..unknown.clone()
    };
    let said = |load| issue_message(&DiagnosticAnalysisIssue::PutOff { load }).render();
    assert_eq!(
        said(busy),
        "This follow-up has no answer yet. The CPU load on the server was too high for this read: \
         avg_instance_cpu_percent was 92.4, and Culprit's limit is 80. The sample was 12.0 s old. Culprit keeps trying \
         as long as the answer is still useful, until a newer sample is below the limit."
    );
    assert_eq!(
        said(short),
        "This follow-up has no answer yet. The server itself reported that it was short of memory: system_memory_low. \
         Culprit keeps trying as long as the answer is still useful, until a sample shows that the load is low enough."
    );
    assert_eq!(
        said(unknown),
        "This follow-up has no answer yet. The load was unknown: the server gave no usable sample. Culprit keeps trying \
         as long as the answer is still useful, until a sample shows that the load is low enough."
    );
}

#[test]
fn a_question_that_failed_because_of_culprit_names_the_rule() {
    let sentence = |rule: Option<&str>| {
        issue_message(&DiagnosticAnalysisIssue::NotPlanned { rule: rule.map(str::to_owned) }).render()
    };
    assert_eq!(
        sentence(Some("fixture.rule")),
        "This follow-up has no answer yet, because a check in Culprit failed (rule fixture.rule). Culprit tries again \
         within a few minutes."
    );
    assert!(sentence(None).contains("(rule unknown)"));
    let given_up = issue_message(&DiagnosticAnalysisIssue::GivenUp { rule: "fixture.rule".into(), tries: 6 }).render();
    assert_eq!(
        given_up,
        "Culprit could not get an answer to this follow-up question. All 6 tries failed because of an error in Culprit \
         (rule fixture.rule), so it has stopped. The rest of the incident isn't affected. Please report the rule. \
         `culprit live` shows what the server is doing now."
    );
}

#[test]
fn a_question_that_the_server_refuses_says_why() {
    let refusal = culprit_model::error::SourceRefusal::unapproved_release("MySQL 8.0.40", &["MySQL 8.4"]);
    let sentence = issue_message(&DiagnosticAnalysisIssue::Refused { refusal }).render();
    assert!(sentence.contains("MySQL 8.0.40"), "{sentence}");
}
