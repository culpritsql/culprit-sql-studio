use culprit_check_kit::test_support::profile;
use culprit_model::{
    ActivityKey, CaptureIdentity, CaptureRevision, DatabaseIdentity, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    i18n::ReportText,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    measurement::CounterUnit,
    native_counters::{CounterNature, MeasurementValue, NativeCounterSample, NativeCounterSet},
    time::ResetMarker,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, TelemetryStream,
    reports::commit_pipeline::{CommitPipelineCounterKind, CommitPipelineIntervalMechanism},
};

use super::{
    super::{Counter, Point},
    *,
};

mod frames;

type Change = fn(&mut NativeCounterSample);

const AT: &str = "2026-10-11T12:00:00Z";

fn capture(id: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: "0".repeat(64).into(),
        source_scope_id: "1".repeat(64),
    }
}

fn report() -> CommitPipelineReport<()> {
    let DiagnosticCaptureRef { capture, manifest_sha256, source_scope_id } = capture("primary");
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "7".into(), generation: "1".into() },
        request: None,
        transaction: None,
    };
    let words: ReportText = culprit_model::message!("view.commit_pipeline.verify").into();
    CommitPipelineReport {
        original: DiagnosticEvidenceRef {
            origin: Default::default(),
            capture,
            manifest_sha256,
            source_scope_id,
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(actor.clone()),
            batch_id: "batch".into(),
            record_id: "record".into(),
            payload_sha256: "2".repeat(64).into(),
            representation_version: 1,
            row_ordinal: 0,
        },
        context: NativeReadContext {
            target: DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None).into(),
            partition: SourcePartition::Target,
            observed_from: AT.into(),
            observed_until: AT.into(),
            database_writable: None,
        },
        observed_at: AT.into(),
        source_state: SourceState::Collected,
        read_complete: true,
        native_rows: 1,
        observed_rows: 1,
        actor,
        statement: None,
        native_wait: None,
        wait_ms: None,
        stage: None,
        inputs: Vec::new(),
        facts: Vec::new(),
        increases: Vec::new(),
        intervals: Vec::new(),
        interval_gaps: Vec::new(),
        context_summaries: Vec::new(),
        examined_rows: 0,
        facts_limited: false,
        title: String::new(),
        summary: words.clone(),
        mechanism: None,
        investigation: words.clone(),
        verify: words,
        limitations: Vec::new(),
    }
}

/// Why two reads around the commit gave no interval. The first read is incomplete, so a pair that may be compared
/// stops at the next rule instead.
fn refusal(captures: [&str; 2], [before, after]: [[&'static str; 2]; 2]) -> Issue {
    let captures = captures.map(capture);
    let coverage = StateSourceCoverage::collected("fixture-counters".into(), 1);
    let frame = |at: usize, [observed_from, observed_until]: [&'static str; 2]| Frame {
        capture: &captures[at],
        read_complete: at == 1,
        context: None,
        observed_from,
        observed_until,
        coverage: &coverage,
        points: Vec::new(),
        key: String::new(),
    };
    let mut report = report();
    append(&[frame(0, before), frame(1, after)], &mut report).unwrap();
    let [gap] = report.interval_gaps.as_slice() else { panic!("one gap, not {:?}", report.interval_gaps) };
    gap.reason
}

#[test]
fn only_two_captures_with_time_between_them_are_compared() {
    let before = ["2026-10-11T11:59:00Z", "2026-10-11T11:59:01Z"];
    let after = ["2026-10-11T12:01:00Z", "2026-10-11T12:01:01Z"];
    assert_eq!(refusal(["a", "b"], [before, after]), Issue::IncompleteRead);
    assert_eq!(refusal(["a", "b"], [[before[0], AT], after]), Issue::IncompleteRead);
    assert_eq!(refusal(["a", "a"], [before, after]), Issue::ObservationOrder);
    let ends_before_it_began = [after[0], "2026-10-11T11:00:00Z"];
    assert_eq!(refusal(["a", "b"], [before, ends_before_it_began]), Issue::ObservationOrder);
}

fn member() -> SharedResourceIdentity {
    let native = |id: &str| NativeIdentity { id: id.into(), qualifiers: Default::default() };
    SharedResourceIdentity {
        engine: profile::ID,
        kind: SharedResourceKind::Instance,
        namespace: native("host"),
        native: native("node"),
    }
}

/// The database whose commit waited, on the server process that counted.
fn owner() -> NativeReadContext {
    NativeReadContext {
        partition: SourcePartition::InstanceLocal { member: Some(member()), epoch: Some("started".into()) },
        database_writable: Some(true),
        ..report().context
    }
}

/// One read of the counters around the commit.
struct Read {
    complete: bool,
    context: Option<NativeReadContext>,
    coverage: StateSourceCoverage,
    scope: MeasurementScope,
    counters: Vec<(CommitPipelineCounterKind, NativeCounterSample)>,
}

fn read(writes: u64) -> Read {
    let mut sample = NativeCounterSample::gauge(
        "writes",
        writes,
        CounterUnit::Count,
        MeasurementScope::Database,
        "fixture_log",
        "log writes",
    );
    sample.nature = CounterNature::Cumulative;
    sample.reset = ResetMarker::Generation("one".into());
    Read {
        complete: true,
        context: Some(owner()),
        coverage: StateSourceCoverage::collected("fixture-counters".into(), 1),
        scope: MeasurementScope::Database,
        counters: vec![(CommitPipelineCounterKind::WriteOperations, sample)],
    }
}

/// What a read of five writes before the commit and one of eight after it give, once `change` has altered them.
fn compared(
    change: impl FnOnce(&mut Read, &mut Read, &mut NativeReadContext),
) -> std::result::Result<CommitPipelineInterval, Issue> {
    let (mut before, mut after, mut report) = (read(5), read(8), report());
    report.context = owner();
    change(&mut before, &mut after, &mut report.context);
    let captures = ["a", "b"].map(capture);
    let reference = report.original.clone();
    let sets = [&before, &after].map(|read| NativeCounterSet {
        identity: NativeIdentity { id: "log".into(), qualifiers: Default::default() },
        scope: read.scope,
        counters: Vec::new(),
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        properties: Default::default(),
    });
    let times = [["2026-10-11T11:59:00Z", "2026-10-11T11:59:01Z"], ["2026-10-11T12:01:00Z", "2026-10-11T12:01:01Z"]];
    let frames = [&before, &after].into_iter().enumerate().map(|(at, read)| Frame {
        capture: &captures[at],
        read_complete: read.complete,
        context: read.context.clone(),
        observed_from: times[at][0],
        observed_until: times[at][1],
        coverage: &read.coverage,
        points: vec![Point {
            reference: &reference,
            set: &sets[at],
            values: read.counters.iter().map(|(kind, sample)| Counter { kind: *kind, sample }).collect(),
        }],
        key: String::new(),
    });
    append(&frames.collect::<Vec<_>>(), &mut report).unwrap();
    match (report.intervals.pop(), report.interval_gaps.as_slice()) {
        (Some(interval), []) => Ok(interval),
        (None, [gap]) => Err(gap.reason),
        other => panic!("one interval or one gap, not {other:?}"),
    }
}

fn counted(
    change: impl FnOnce(&mut NativeCounterSample, &mut NativeCounterSample),
) -> std::result::Result<MeasurementValue, Issue> {
    compared(|before, after, _| change(&mut before.counters[0].1, &mut after.counters[0].1))
        .map(|mut interval| interval.values.remove(0).value)
}

#[test]
fn two_reads_of_one_counter_give_what_was_added_between_them() {
    let interval = compared(|_, _, _| ()).unwrap();
    assert_eq!(interval.values[0].value, MeasurementValue::count(3));
    assert_eq!(interval.scope_basis, CommitPipelineIntervalScope::LocalDatabase { database_writable: true });
    assert_eq!(interval.mechanisms, [CommitPipelineIntervalMechanism::LocalWriteWork]);
    let still = compared(|before, _, _| before.counters[0].1.value = MeasurementValue::count(8)).unwrap();
    assert_eq!(still.values[0].value, MeasurementValue::count(0));
    assert_eq!(still.mechanisms, [], "nothing was written");
}

/// A counter that means something else in the second read has no difference.
#[test]
fn a_counter_is_compared_only_with_itself() {
    let changes: [(&str, Change); 8] = [
        ("key", |sample| sample.key = "other".into()),
        ("object", |sample| sample.native_object = "other".into()),
        ("name", |sample| sample.native_name = "other".into()),
        ("instance", |sample| sample.native_instance = Some("other".into())),
        ("type", |sample| sample.native_type = Some("other".into())),
        ("nature", |sample| sample.nature = CounterNature::Gauge),
        ("unit", |sample| sample.unit = CounterUnit::Bytes),
        ("scope", |sample| sample.scope = MeasurementScope::Server),
    ];
    for (part, change) in changes {
        assert_eq!(counted(|before, _| change(before)), Err(Issue::CounterMeaningChanged), "{part} before");
        assert_eq!(counted(|_, after| change(after)), Err(Issue::CounterMeaningChanged), "{part} after");
    }
}

#[test]
fn a_counter_that_may_have_been_reset_has_no_difference() {
    let reset =
        |before: ResetMarker, after: ResetMarker| counted(|first, last| (first.reset, last.reset) = (before, after));
    let generation = |id: &str| ResetMarker::Generation(id.into());
    assert_eq!(reset(ResetMarker::Unknown, generation("one")), Err(Issue::UnknownReset));
    assert_eq!(reset(generation("one"), ResetMarker::Unknown), Err(Issue::UnknownReset));
    assert_eq!(reset(generation("one"), generation("two")), Err(Issue::ChangedReset));
    let at = |time: &str| reset(ResetMarker::At(time.into()), ResetMarker::At(time.into()));
    assert_eq!(at(AT), Ok(MeasurementValue::count(3)));
    assert_eq!(at("2026-10-11T12:00:01Z"), Err(Issue::ResetAfterObservation));
}

#[test]
fn a_counter_that_went_down_is_told_from_one_without_a_value() {
    let values = |before: MeasurementValue, after: MeasurementValue, unit| {
        counted(|first, last| {
            (first.value, first.unit) = (before, unit);
            (last.value, last.unit) = (after, unit);
        })
    };
    let real = MeasurementValue::Real;
    let count = MeasurementValue::count;
    assert_eq!(values(count(8), count(5), CounterUnit::Count), Err(Issue::CounterDecreased));
    assert_eq!(values(real(2.5), real(1.0), CounterUnit::Milliseconds), Err(Issue::CounterDecreased));
    assert_eq!(values(real(1.0), real(2.5), CounterUnit::Milliseconds), Ok(real(1.5)));
    assert_eq!(values(real(1.0), real(2.5), CounterUnit::Count), Err(Issue::ValueUnavailable));
    assert_eq!(values(real(2.5), real(2.5), CounterUnit::Count), Err(Issue::ValueUnavailable));
}

#[test]
fn a_counter_has_to_be_there_once_in_both_reads() {
    let issue = |change: fn(&mut Read, &mut Read)| compared(|before, after, _| change(before, after)).unwrap_err();
    assert_eq!(issue(|before, _| before.counters.clear()), Issue::CounterMissing);
    assert_eq!(issue(|_, after| after.counters.clear()), Issue::CounterMissing);
    assert_eq!(issue(|before, _| before.counters.extend_from_within(..)), Issue::CounterMissing);
    // Listed twice in the second read, each copy is refused for the same reason.
    assert_eq!(issue(|_, after| after.counters.extend_from_within(..)), Issue::CounterMeaningChanged);
}

#[test]
fn a_read_that_left_something_out_is_not_compared() {
    let issue = |change: fn(&mut Read)| {
        let first = compared(|before, _, _| change(before)).unwrap_err();
        assert_eq!(compared(|_, after, _| change(after)).unwrap_err(), first);
        first
    };
    assert_eq!(issue(|read| read.complete = false), Issue::IncompleteRead);
    assert_eq!(issue(|read| read.coverage.state = SourceState::Partial), Issue::IncompleteSource);
    assert_eq!(issue(|read| read.coverage.complete_scope = false), Issue::IncompleteSource);
    assert_eq!(issue(|read| read.context = None), Issue::NativeOwnerChanged);
    let restarted = |read: &mut Read| {
        read.context.as_mut().unwrap().partition =
            SourcePartition::InstanceLocal { member: Some(member()), epoch: Some("again".into()) };
    };
    assert_eq!(issue(restarted), Issue::NativeOwnerChanged);
}

/// A database that changed its role between the reads wrote its log for two reasons.
#[test]
fn a_databases_role_has_to_be_known_and_stay() {
    let roles = |before: Option<bool>, after: Option<bool>, waited: Option<bool>| {
        compared(|first, last, context| {
            first.context.as_mut().unwrap().database_writable = before;
            last.context.as_mut().unwrap().database_writable = after;
            context.database_writable = waited;
        })
        .map(|interval| interval.scope_basis)
    };
    let (yes, no) = (Some(true), Some(false));
    assert_eq!(roles(no, no, no), Ok(CommitPipelineIntervalScope::LocalDatabase { database_writable: false }));
    for unknown in [roles(None, yes, yes), roles(yes, None, yes), roles(yes, yes, None)] {
        assert_eq!(unknown, Err(Issue::DatabaseRoleUnknown));
    }
    for changed in [roles(no, yes, yes), roles(yes, no, yes), roles(yes, yes, no)] {
        assert_eq!(changed, Err(Issue::DatabaseRoleChanged));
    }
}

/// Counters of the whole server belong to it, whichever role its databases have.
#[test]
fn a_servers_counters_are_compared_for_the_server() {
    let served = |read: &mut Read| {
        read.scope = MeasurementScope::Server;
        read.counters[0].1.scope = MeasurementScope::Server;
        read.context.as_mut().unwrap().target = CollectionTarget::Shared(member());
    };
    let shared = compared(|before, after, _| {
        served(before);
        served(after);
    });
    assert_eq!(shared.unwrap().scope_basis, CommitPipelineIntervalScope::SharedServerIndependentOfDatabaseRole);
    assert_eq!(compared(|_, after, _| served(after)).unwrap_err(), Issue::NativeOwnerChanged);
    let elsewhere = compared(|before, after, _| {
        (before.scope, after.scope) = (MeasurementScope::Server, MeasurementScope::Server);
    });
    assert_eq!(elsewhere.unwrap_err(), Issue::ScopeUnavailable, "a database's read can't hold the server's counters");
    assert_eq!(compared(|_, after, _| after.scope = MeasurementScope::Server).unwrap_err(), Issue::ScopeUnavailable);
}
