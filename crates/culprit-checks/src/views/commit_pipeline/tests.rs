//! Which waits belong to a commit, and which rows of a read may say where it waits.
use super::*;
use crate::views::activity_fixture::{Point, Source, quiet, receipts, recorded, replaced, running, source, waiting};
use culprit_model::{NativeActivityIdentity, derived_diagnosis::DerivedParticipantRole as Role};
use culprit_protocol::{
    batch_id,
    derived_diagnosis::participants::DerivedParticipantStatement,
    reports::commit_pipeline::{CommitPipelineIncrease, CommitPipelineOriginal, CommitPipelineProducerActor},
};

fn flushes(native: &str) -> Option<CommitPipelineStage> {
    (native == "commit").then_some(CommitPipelineStage::LocalLogFlush)
}

/// A session that waits for its own commit.
fn committing(session: &str) -> Point {
    let mut point = waiting(running(session), Vec::new());
    point.waiting_on_lock = Some(false);
    point.wait.as_mut().unwrap().native_type = Some("commit".into());
    point
}

/// The report about the first row.
fn reported(source: &Source, rows: &[Point], complete: bool) -> CommitPipelineReport<()> {
    let receipts = receipts(source, rows);
    let frame = recorded(source, rows, &receipts, complete);
    Primary::from_frame(&frame, &receipts[0]).unwrap().report(flushes).unwrap()
}

#[test]
fn only_a_complete_read_of_a_known_request_says_where_its_commit_waits() {
    let stage = |source: &Source, point: Point, complete| {
        reported(source, std::slice::from_ref(&point), complete).stage.is_some()
    };
    let one = source(1);
    assert!(stage(&one, committing("7"), true));
    assert!(!stage(&one, committing("7"), false), "rows are missing");
    assert!(!stage(&one, replaced(committing("7")), true), "another session may have the number by now");
    let changed = |change: fn(&mut Point)| {
        let mut point = committing("7");
        change(&mut point);
        point
    };
    assert!(!stage(&one, changed(|point| point.statement_identity = None), true));
    assert!(!stage(&one, changed(|point| point.scope = ActivityScopeBasis::OtherDatabase), true));
    assert!(!stage(&one, changed(|point| point.scope = ActivityScopeBasis::BlockingReference), true));
    assert!(!stage(&one, changed(|point| point.wait = None), true));
    let mut idle = quiet("7");
    idle.wait = committing("7").wait;
    assert!(!stage(&one, idle, true));

    let mut elsewhere = source(1);
    elsewhere.partition = SourcePartition::Target;
    assert!(!stage(&elsewhere, committing("7"), true), "no server process owns the read");
    let refused = |error_code| {
        let mut partial = source(1);
        let name = partial.snapshot.coverage.source.clone();
        partial.snapshot.coverage = StateSourceCoverage { error_code, ..StateSourceCoverage::observed(name, 1, false) };
        partial
    };
    assert!(stage(&refused(Some(ErrorCode::Timeout)), committing("7"), true));
    assert!(!stage(&refused(Some(ErrorCode::PermissionDenied)), committing("7"), true));
    let mut restarted = refused(Some(ErrorCode::Timeout));
    restarted.snapshot.epoch = None;
    assert!(!stage(&restarted, committing("7"), true), "the read doesn't know which start it saw");
}

/// The engine's own word for the wait comes first. A rate limit is also known by its class.
#[test]
fn a_rate_limit_needs_no_known_name() {
    let limited = |class| {
        let mut point = committing("7");
        let wait = point.wait.as_mut().unwrap();
        (wait.class, wait.native_type) = (class, Some("limit".into()));
        stage(&point, flushes)
    };
    let governed = CommitPipelineStage::RateGovernance { component: None };
    assert_eq!(limited(Some(ActivityWaitClass::LogRateGovernance)), Some(governed));
    assert_eq!([limited(Some(ActivityWaitClass::WorkerQueue)), limited(None)], [None, None]);
    assert_eq!(stage(&committing("7"), flushes), Some(CommitPipelineStage::LocalLogFlush));
}

#[test]
fn a_receipt_has_to_name_a_row_of_this_read() {
    let (source, rows) = (source(2), [committing("7"), committing("8")]);
    let receipts = receipts(&source, &rows);
    let frame = recorded(&source, &rows, &receipts, true);
    assert!(Primary::from_frame(&frame, &receipts[1]).is_ok());
    let mut other = receipts[0].clone();
    other.row_ordinal = 1;
    assert!(Primary::from_frame(&frame, &other).is_err());
}

/// What a capture of this owner is to a commit on the server process that `source` read.
#[test]
fn a_capture_counts_only_for_its_own_server_process() {
    use CommitPipelineContextBinding::{Foreign, SameNativeOwner, SharedNativeOwner, Unqualified};
    let mut report = reported(&source(1), &[committing("7")], true);
    let own = report.context.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = own.partition.clone() else { unreachable!() };
    let shared = CollectionTarget::Shared(member.clone());
    let other = |context: &NativeReadContext| {
        let SourcePartition::InstanceLocal { member, .. } = &context.partition else { unreachable!() };
        SourcePartition::InstanceLocal { member: member.clone(), epoch: Some("another start".into()) }
    };
    let database = |name| culprit_model::DatabaseIdentity::server(own.target.engine(), name, "db.invalid", 1000, None);
    let of = |target: CollectionTarget| Some(NativeReadContext { target, ..own.clone() });
    let original = report.original.capture_ref();
    let mut binding = |context: Option<NativeReadContext>| {
        let target = own.target.clone();
        let capture = Capture {
            original: &original,
            source: "counters",
            target: &target,
            context,
            observed_from: "",
            observed_until: "",
            sources: &[],
            read_complete: true,
        };
        capture.record_coverage(&mut report);
        let input = report.inputs.pop().unwrap();
        let admitted = matches!(input.binding, SameNativeOwner | SharedNativeOwner);
        assert_eq!(capture.admitted_context(&own).is_some(), admitted);
        assert_eq!(input.context.is_some(), admitted);
        input.binding
    };
    assert_eq!(binding(Some(own.clone())), SameNativeOwner);
    assert_eq!(binding(of(shared.clone())), SharedNativeOwner);
    assert_eq!(binding(of(database("invoices").into())), Foreign);
    assert_eq!(binding(Some(NativeReadContext { partition: other(&own), ..own.clone() })), Foreign);
    let unowned = NativeReadContext { partition: SourcePartition::Target, ..own.clone() };
    assert_eq!([binding(Some(unowned)), binding(None)], [Unqualified, Unqualified]);

    let mut neighbour = member;
    neighbour.native = culprit_model::identity::NativeIdentity::new("another node");
    for (target, relevant) in [
        (own.target.clone(), true),
        (shared, true),
        (database("invoices").into(), false),
        (CollectionTarget::Shared(neighbour), false),
    ] {
        let before = report.examined_rows;
        assert_eq!(examine(&mut report, &target, 3).unwrap(), relevant, "{target:?}");
        assert_eq!(report.examined_rows - before, if relevant { 3 } else { 0 });
    }
}

#[test]
fn a_report_keeps_a_limited_number_of_facts() {
    let limited = |add: fn(&mut CommitPipelineReport<()>), count| {
        let mut report = reported(&source(1), &[committing("7")], true);
        (0..count).for_each(|_| add(&mut report));
        (report.inputs.len() + report.facts.len() + report.increases.len(), report.facts_limited)
    };
    let coverage: fn(&mut CommitPipelineReport<()>) = |report| {
        let (original, target) = (report.original.capture_ref(), report.context.target.clone());
        let capture = Capture {
            original: &original,
            source: "counters",
            target: &target,
            context: None,
            observed_from: "",
            observed_until: "",
            sources: &[],
            read_complete: true,
        };
        capture.record_coverage(report);
    };
    let fact: fn(&mut CommitPipelineReport<()>) = |report| admit(report, ());
    let increase: fn(&mut CommitPipelineReport<()>) = |report| {
        let capture = report.original.capture_ref();
        let grown = CommitPipelineIncrease::CatalogLogAllocationBytes {
            before: capture.clone(),
            after: capture,
            bytes: "1".into(),
        };
        record_increases(report, [grown]);
    };
    for add in [coverage, fact, increase] {
        assert_eq!(limited(add, MAX_COMMIT_PIPELINE_FACTS), (MAX_COMMIT_PIPELINE_FACTS, false));
        assert_eq!(limited(add, MAX_COMMIT_PIPELINE_FACTS + 1), (MAX_COMMIT_PIPELINE_FACTS, true));
    }
}

/// The session that wrote the log is named only when it is idle and still the same one.
#[test]
fn an_idle_session_that_wrote_log_contributed_and_its_last_batch_is_only_context() {
    let explained = |producer: Point, change: fn(&mut CommitPipelineReport<()>, &mut CommitPipelineProducerActor)| {
        let (source, rows) = (source(3), [committing("7"), producer, quiet("9")]);
        let receipts = receipts(&source, &rows);
        let frame = recorded(&source, &rows, &receipts, true);
        let mut report = Primary::from_frame(&frame, &receipts[0]).unwrap().report(flushes).unwrap();
        render(&mut report, |_: &()| unreachable!());
        let mut actor = CommitPipelineProducerActor { actor: rows[1].key.clone(), reference: receipts[1].clone() };
        let mut before = receipts[1].clone();
        before.capture.observation_id = "an earlier poll".into();
        before.batch_id = batch_id("an earlier poll", before.stream).unwrap();
        change(&mut report, &mut actor);
        report.increases.push(CommitPipelineIncrease::TransactionLogBytes {
            session: rows[1].key.session.clone(),
            transaction: NativeActivityIdentity { id: "1".into(), generation: "1".into() },
            before: Box::new(before),
            after: Box::new(receipts[1].clone()),
            bytes: "1000".into(),
            actor: Some(Box::new(actor)),
        });
        let taken = incident(report, &frame).ok()?.participants;
        let of = |role| taken.entries.iter().filter(|entry| entry.is(role)).count();
        assert!(taken.entries.iter().all(|entry| entry.statements.iter().all(|statement| {
            matches!(
                statement,
                DerivedParticipantStatement::Suffered { .. } | DerivedParticipantStatement::Previous { .. }
            )
        })));
        Some((of(Role::Affected), of(Role::Contributor)))
    };
    assert_eq!(explained(quiet("8"), |_, _| ()), Some((1, 1)));
    assert_eq!(explained(running("8"), |_, _| ()), None, "it runs something else by now");
    assert_eq!(explained(replaced(quiet("8")), |_, _| ()), None);
    let open = || {
        let mut point = quiet("8");
        point.idle = false;
        point
    };
    assert_eq!(explained(open(), |_, _| ()), None);
    assert_eq!(explained(quiet("8"), |_, actor| actor.reference.row_ordinal = 2), None);
    assert_eq!(explained(quiet("8"), |report, actor| report.actor = actor.actor.clone()), None);
    assert_eq!(explained(quiet("8"), |report, _| report.mechanism = None), Some((0, 0)));
}

#[test]
fn a_denied_or_empty_read_supports_no_commit_stage() {
    let partial = |error_code| StateSourceCoverage {
        error_code,
        ..StateSourceCoverage::observed("fixture-activity".into(), 1, false)
    };
    for (coverage, supports) in [
        (StateSourceCoverage::collected("fixture-activity".into(), 1), true),
        (partial(None), true),
        (partial(Some(ErrorCode::Timeout)), true),
        (partial(Some(ErrorCode::PermissionDenied)), false),
        (StateSourceCoverage::collected("fixture-activity".into(), 0), false),
        (StateSourceCoverage::unavailable("fixture-activity".into(), ErrorCode::Timeout, None), false),
    ] {
        assert_eq!(supports_a_stage(&coverage), supports, "{coverage:?}");
    }
}

/// A fact that is only part of what the server knows limits what the whole report can say.
#[test]
fn a_report_says_when_a_fact_is_only_a_part() {
    let told = |change: fn(&mut CommitPipelineOriginal)| {
        let (source, rows) = (source(1), [committing("7")]);
        let receipts = receipts(&source, &rows);
        let frame = recorded(&source, &rows, &receipts, true);
        let mut report: CommitPipelineReport<CommitPipelineOriginal> =
            Primary::from_frame(&frame, &receipts[0]).unwrap().report(flushes).unwrap();
        let mut fact = CommitPipelineOriginal {
            reference: receipts[0].clone(),
            context: report.context.clone(),
            source_state: SourceState::Collected,
            complete_source_scope: true,
            read_complete: true,
        };
        change(&mut fact);
        report.facts.push(fact);
        render(&mut report, |fact| (fact, FactSummary::FileIo));
        report.limitations.iter().any(|said| *said == t!("view.commit_pipeline.limit.partial"))
    };
    assert!(!told(|_| {}));
    assert!(told(|fact| fact.read_complete = false));
    assert!(told(|fact| fact.complete_source_scope = false));
    assert!(told(|fact| fact.source_state = SourceState::Partial));
    assert!(told(|fact| fact.source_state = SourceState::Unavailable));
}

/// Who writes little and commits at once has no open transaction that shows it.
#[test]
fn only_a_limited_log_rate_says_where_small_writers_show() {
    let told = |stage| {
        let mut report = reported(&source(1), &[committing("7")], true);
        report.stage = stage;
        render(&mut report, |_| unreachable!());
        report.limitations.iter().any(|said| *said == t!("view.commit_pipeline.limit.small_writers"))
    };
    assert!(told(Some(CommitPipelineStage::RateGovernance { component: None })));
    assert!(!told(Some(CommitPipelineStage::LocalLogFlush)) && !told(None));
}

/// So does an input that was read in part.
#[test]
fn a_report_says_when_an_input_was_read_in_part() {
    let told = |read_complete, state: Option<SourceState>| {
        let mut report = reported(&source(1), &[committing("7")], true);
        let (original, target) = (report.original.capture_ref(), report.context.target.clone());
        let sources: Vec<_> = state
            .map(|state| StateSourceCoverage { state, ..StateSourceCoverage::collected("counters".into(), 1) })
            .into_iter()
            .collect();
        let capture = Capture {
            original: &original,
            source: "counters",
            target: &target,
            context: Some(report.context.clone()),
            observed_from: "",
            observed_until: "",
            sources: &sources,
            read_complete,
        };
        capture.record_coverage(&mut report);
        render(&mut report, |_| unreachable!());
        report.limitations.iter().any(|said| *said == t!("view.commit_pipeline.limit.partial"))
    };
    assert!(!told(true, None) && !told(true, Some(SourceState::Collected)));
    assert!(told(false, None) && told(true, Some(SourceState::Partial)) && told(true, Some(SourceState::Unavailable)));
}

#[test]
fn the_summary_says_how_much_is_known_of_the_wait() {
    let said = |stage, qualified| words::summary(stage, qualified).to_string();
    let flush = Some(CommitPipelineStage::LocalLogFlush);
    assert_eq!(said(flush, true), t!("view.commit_pipeline.summary.observed"));
    assert_eq!(said(None, true), t!("view.commit_pipeline.summary.unknown"));
    assert_eq!(said(None, false), t!("view.commit_pipeline.summary.unqualified"));
}
