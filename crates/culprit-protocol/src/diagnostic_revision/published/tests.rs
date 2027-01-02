//! What the public copy of a revision can show by itself, and what makes it contradict itself.
use super::*;
use crate::{
    ActivityWaitOwner, CollectionBudget, CollectionTarget, DiagnosticAnalysisStatus, DiagnosticCaptureDescription,
    blocking::{SeenQueue, WaitHead},
    diagnostic_revision::{DiagnosticRevision, HistoryOf, Told},
    diagnostic_scope::DiagnosticScope,
    source_read::{
        SourceReadStage, SourceReadStageState, SourceReadStages,
        tests::{
            at,
            episode::{Asked, Episode, Intent, Never, Question, Report, Signal, evidence, report},
            incident,
        },
    },
};
use culprit_model::Digest;

type Public = PublishedRevision<Never, Signal, Report, Question, Question>;

fn digest(name: &str) -> String {
    Digest::sha256(name.as_bytes()).into_string()
}

/// Its question started from the row that opened the incident, and its report has a row of its own.
fn original() -> DiagnosticRevision<Episode, Intent> {
    let stage = SourceReadStage::new(Asked::new(Question::Live), SourceReadStageState::Pending);
    let episode = HistoryOf::<Episode> {
        source_reads: SourceReadStages::from_stages(vec![stage]).unwrap(),
        analysis: DiagnosticAnalysisStatus::Analyzed,
        report: Some(report(evidence("report"))),
        latest: evidence("latest"),
        last_seen_at: at(1),
        ..incident(Signal::Waits)
    };
    DiagnosticRevision::between(None, Episode(episode), at(1).as_str()).unwrap().unwrap()
}

fn public(original: &DiagnosticRevision<Episode, Intent>) -> Public {
    let questions = original.episode.0.source_reads.iter().map(|stage| PublishedQuestion {
        question: Question::Live,
        focus_key: digest("question"),
        state: PublishedQuestionState::Pending,
        result: None,
        shared_from: None,
        context_reuse: None,
        asked_from: InputPositions::among(&original.inputs, stage.focus.references()).unwrap(),
        answered_from: InputPositions::default(),
        content_sha256: digest("the original question").into(),
        withheld: vec![WithheldPart::Target, WithheldPart::Proof],
    });
    PublishedRevision {
        id: original.id.clone(),
        controller_version: original.controller_version,
        episode: original.episode.0.with_questions(questions.collect()),
        previous_revision: original.previous_revision,
        inputs: original.inputs.clone(),
        analyzed_at: original.analyzed_at.clone(),
        investigation: None,
    }
}

#[test]
fn a_public_copy_names_the_same_originals_in_the_same_roles_as_its_original() {
    let original = original();
    let copy = public(&original);
    let named = |links: Vec<DiagnosticAncestryReference<'_>>| links.iter().map(|link| format!("{link:?}")).collect();
    let (of_original, of_copy): (Vec<String>, Vec<String>) =
        (named(original.referenced_evidence().unwrap()), named(copy.referenced_evidence().unwrap()));
    assert_eq!(of_copy, of_original);
    assert!(of_copy.iter().any(|link| link.contains("SourceBasis")), "{of_copy:?}");
    assert_eq!(copy.withheld().collect::<Vec<_>>(), [WithheldPart::Target, WithheldPart::Proof]);
}

/// The server's name for a locked row has a hash of its key, so a digest of that name confirms a guess of the key.
#[test]
fn a_public_copy_says_whom_a_queue_waits_for_and_withholds_what_recognizes_its_lock() {
    let mut original = original();
    let head = WaitHead {
        owner: ActivityWaitOwner::Session { id: "61".into(), generation: Some("1".into()) },
        transaction: Some("9001".into()),
    };
    let lock = digest("KEY: 5:72057594043432960 (8194443284a0)");
    let queue = SeenQueue { head: Some(head), lock_digest: Some(lock.clone().into()), only_counted: false };
    original.episode.0.queue = Some(queue.clone());
    let copy = public(&original);
    let shown = copy.episode.queue.as_ref().unwrap();
    assert_eq!(shown.head, queue.head);
    assert!(shown.is_valid() && shown.lock_digest.as_ref().unwrap().is_withheld());
    // The archive's rows are written whole, so nothing else would leave it out of them.
    assert!(!serde_json::to_string(&copy).unwrap().contains(&lock));
    assert!(copy.referenced_evidence().is_ok());
}

/// Steps that tell a person nothing new aren't published, so the revision that a reader has before this one can have a much
/// lower number.
#[test]
fn a_reader_can_have_any_earlier_revision_and_no_later_one() {
    let mut copy = public(&original());
    copy.episode.revision = "4".parse().unwrap();
    copy.previous_revision = copy.episode.revision.previous();
    for (told, before, is_right) in [
        ("4", Some("1"), true),
        ("4", Some("3"), true),
        ("3", Some("1"), true),
        ("1", None, true),
        ("4", None, false),
        ("4", Some("4"), false),
        ("5", Some("1"), false),
    ] {
        let previous = before.map(|before| before.parse().unwrap());
        copy.episode.told = Told { revision: told.parse().unwrap(), previous, beside: None };
        assert_eq!(copy.referenced_evidence().is_ok(), is_right, "{told} after {before:?}");
    }
    copy.episode.told = Told { revision: EpisodeRevision::FIRST, previous: None, beside: None };
    copy.previous_revision = Some(EpisodeRevision::FIRST);
    assert!(copy.referenced_evidence().is_err(), "the journal has every step");
}

/// The answer of a read would stand with the incident that didn't ask for it.
#[test]
fn a_public_copy_has_the_investigation_that_its_own_incident_names() {
    let mut good = public(&original());
    let lineage = PublishedLineage {
        intent_key: digest("intent"),
        episode_id: good.episode.id.clone(),
        episode_revision: EpisodeRevision::FIRST,
        recipe_id: "waits".into(),
        recipe_version: 1,
        budget: CollectionBudget::default(),
        component: ComponentVersion::package("collector", "1", None),
        admission: PublishedAdmission::<Question>::Measured {
            qualification_key: digest("measured"),
            cost_evidence: Box::new(evidence("cost")),
        },
        execution: PublishedExecution::Database,
    };
    good.episode.investigation_event = Some(digest("event"));
    good.investigation = Some(Box::new(PublishedInvestigation {
        key: digest("event"),
        lineage,
        attempt: None,
        source_work: SourceWorkState::NotStarted,
        outcome: DiagnosticInvestigationOutcome::Admitted,
        asked_from: InputPositions::default(),
        withheld: vec![],
    }));
    assert!(good.holds_together());
    let mut of_another = good.clone();
    of_another.investigation.as_mut().unwrap().lineage.episode_id = digest("another incident");
    assert!(!of_another.holds_together());
    good.episode.investigation_event = Some(digest("another event"));
    assert!(!good.holds_together());
}

/// The archive has a diagnosis and its revisions in several files.
#[test]
fn a_revision_belongs_to_the_diagnosis_with_its_version_its_time_and_its_target() {
    let copy = public(&original());
    let scope = copy.episode.scope.clone();
    let accepts = |change: fn(&mut DiagnosticCaptureDescription<DiagnosticScope<Never>>, &mut Public)| {
        let mut copy = copy.clone();
        let mut description = DiagnosticCaptureDescription {
            controller_version: copy.controller_version,
            parent: evidence("poll").capture_ref(),
            step_id: digest("step"),
            analyzed_at: copy.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(scope.binding_key().unwrap(), scope.clone())].into(),
            refusals: Default::default(),
        };
        change(&mut description, &mut copy);
        description.validate_published(&scope.target, &copy).is_ok()
    };
    assert!(accepts(|_, _| {}));
    assert!(!accepts(|description, _| description.controller_version += 1));
    assert!(!accepts(|description, _| description.analyzed_at = at(9)));
    assert!(!accepts(|description, _| description.scope_bindings.clear()));
    assert!(!accepts(|_, copy| {
        let CollectionTarget::Database(database) = &mut copy.episode.scope.target else { unreachable!() };
        database.database = "another".into();
    }));
}

#[test]
fn a_public_copy_whose_parts_contradict_each_other_is_refused() {
    let good = public(&original());
    let result = evidence("answer").capture_ref();
    type Change<'c> = &'c dyn Fn(&mut Public);
    let changes: [(&str, Change<'_>); 16] = [
        ("no controller", &|copy| copy.controller_version = 0),
        ("no revision ID", &|copy| copy.id = "one".into()),
        ("no incident ID", &|copy| copy.episode.id = "one".into()),
        ("first seen after it was last seen", &|copy| copy.episode.first_seen_at = at(9)),
        ("two times of one row", &|copy| copy.episode.latest = copy.episode.first.clone()),
        ("a report without its row", &|copy| copy.inputs.retain(|input| *input != evidence("report"))),
        ("the same row twice", &|copy| copy.inputs.push(copy.inputs[0].clone())),
        ("a question about a row that isn't there", &|copy| {
            copy.episode.source_reads[0].asked_from = InputPositions(vec![40]);
        }),
        ("no question ID", &|copy| copy.episode.source_reads[0].focus_key = "wait".into()),
        ("no digest of the original question", &|copy| {
            copy.episode.source_reads[0].content_sha256 = OriginalDigest::withheld();
        }),
        ("an answer without its capture", &|copy| {
            copy.episode.source_reads[0].state = PublishedQuestionState::Answered;
        }),
        ("a capture without an answer", &|copy| copy.episode.source_reads[0].result = Some(result.clone())),
        ("rows of an answer that there isn't", &|copy| {
            copy.episode.source_reads[0].answered_from = InputPositions(vec![0]);
        }),
        ("somebody who asked, without an answer", &|copy| {
            copy.episode.source_reads[0].shared_from = Some(digest("another question"));
        }),
        ("an investigation that is only named", &|copy| copy.episode.investigation_event = Some(digest("event"))),
        ("too many questions", &|copy| {
            let question = copy.episode.source_reads[0].clone();
            copy.episode.source_reads = vec![question; MAX_SOURCE_READ_STAGES + 1];
        }),
    ];
    assert!(good.referenced_evidence().is_ok());
    for (what, change) in changes {
        let mut copy = good.clone();
        change(&mut copy);
        assert!(copy.referenced_evidence().is_err(), "{what}");
    }
}
