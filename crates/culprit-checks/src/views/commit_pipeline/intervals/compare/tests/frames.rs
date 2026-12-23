//! Which reads of the counters reach a comparison, and what the report then says of the work between them.
use super::*;
use crate::views::commit_pipeline::{Capture, OperationalSample, intervals};
use culprit_model::t;
use culprit_protocol::reports::commit_pipeline::{CommitPipelineCounter, CommitPipelineOriginal, CommitPipelineStage};

/// A row of a read: the counters of the log, or when those of one of its files began.
#[derive(Clone, Copy)]
enum Row<'a> {
    Counters(&'a NativeCounterSet),
    File(&'a ResetMarker),
}

impl<'a> OperationalSample<'a> for Row<'a> {
    type Fact = ();
    fn counters(&self) -> Option<&'a NativeCounterSet> {
        match self {
            Row::Counters(set) => Some(set),
            Row::File(_) => None,
        }
    }
    fn file_reset(&self) -> Option<&'a ResetMarker> {
        match self {
            Row::Counters(_) => None,
            Row::File(reset) => Some(reset),
        }
    }
    fn counter_fact(_: CommitPipelineOriginal, _: Vec<CommitPipelineCounter>) {}
    fn native_fact(&self, _: CommitPipelineOriginal) -> Option<()> {
        None
    }
}

fn kind(_: &str, _: &NativeCounterSet, sample: &NativeCounterSample) -> Option<CommitPipelineCounterKind> {
    match sample.key.as_str() {
        "writes" => Some(CommitPipelineCounterKind::WriteOperations),
        "full" => Some(CommitPipelineCounterKind::BufferFullWrites),
        "time" => Some(CommitPipelineCounterKind::WriteTime),
        _ => None,
    }
}

type Values<'a> = &'a [(&'a str, MeasurementValue)];

fn counters(values: Values<'_>) -> NativeCounterSet {
    let sample = |(key, value): &(&str, MeasurementValue)| {
        let mut sample = read(0).counters.remove(0).1;
        sample.key = (*key).into();
        sample.value = value.clone();
        if *key == "time" {
            sample.unit = CounterUnit::Milliseconds;
        }
        sample
    };
    NativeCounterSet {
        identity: NativeIdentity { id: "log".into(), qualifiers: Default::default() },
        scope: MeasurementScope::Database,
        counters: values.iter().map(sample).collect(),
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        properties: Default::default(),
    }
}

const COUNTERS: &str = "fixture-counters";

/// One read before the commit and one after it, each with one row, for a commit that waited in this stage.
fn told(stage: Option<CommitPipelineStage>, rows: &[Row<'_>], sources: &[&str]) -> Result<CommitPipelineReport<()>> {
    let mut report = CommitPipelineReport { stage, context: owner(), ..report() };
    let captures = ["a", "b"].map(capture);
    let times = [["2026-10-11T11:59:00Z", "2026-10-11T11:59:01Z"], ["2026-10-11T12:01:00Z", "2026-10-11T12:01:01Z"]];
    let sources: Vec<_> = sources.iter().map(|&name| StateSourceCoverage::collected(name.into(), 1)).collect();
    let (target, reference) = (report.context.target.clone(), report.original.clone());
    let mut frames = intervals::CounterFrames::default();
    for (at, row) in rows.iter().enumerate() {
        let capture = Capture {
            original: &captures[at],
            source: "fixture",
            target: &target,
            context: Some(owner()),
            observed_from: times[at][0],
            observed_until: times[at][1],
            sources: &sources,
            read_complete: true,
        };
        frames.observe(&capture, [(&reference, COUNTERS, *row)], kind, &mut report)?;
    }
    frames.finish(&mut report)?;
    intervals::render(&mut report);
    Ok(report)
}

/// The report about these counters before and after the commit.
fn between(stage: CommitPipelineStage, before: Values<'_>, after: Values<'_>) -> CommitPipelineReport<()> {
    let sets = [counters(before), counters(after)];
    told(Some(stage), &[Row::Counters(&sets[0]), Row::Counters(&sets[1])], &[COUNTERS]).unwrap()
}

fn issues(report: &CommitPipelineReport<()>) -> Vec<Issue> {
    report.interval_gaps.iter().map(|gap| gap.reason).collect()
}

use CommitPipelineStage::{LocalLogWrite, LogSpaceReuse};

const COUNT: fn(u64) -> MeasurementValue = MeasurementValue::count;

/// Counters say more about a commit only once it is known which of its stages waited.
#[test]
fn reads_are_compared_only_for_a_known_stage() {
    let sets = [counters(&[("writes", COUNT(5))]), counters(&[("writes", COUNT(8))])];
    let rows = [Row::Counters(&sets[0]), Row::Counters(&sets[1])];
    let known = told(Some(LocalLogWrite), &rows, &[COUNTERS]).unwrap();
    assert_eq!((known.intervals.len(), issues(&known), known.facts.len()), (1, vec![], 2));
    let unknown = told(None, &rows, &[COUNTERS]).unwrap();
    assert_eq!((unknown.intervals.len(), issues(&unknown), unknown.facts.len()), (0, vec![], 2));
    assert!(told(Some(LocalLogWrite), &rows, &[COUNTERS, COUNTERS]).is_err(), "one source covered twice");
    assert!(told(Some(LocalLogWrite), &rows, &["other"]).is_err(), "a row of a source nobody read");
}

/// Without a pair of reads the report says what stood in the way, once.
#[test]
fn a_comparison_that_isnt_there_has_one_reason() {
    let none = told(Some(LocalLogWrite), &[], &[COUNTERS]).unwrap();
    assert_eq!(issues(&none), [Issue::MissingEndpoint]);
    let other = counters(&[("other", COUNT(5))]);
    let unrelated = told(Some(LocalLogWrite), &[Row::Counters(&other)], &[COUNTERS]).unwrap();
    assert_eq!(issues(&unrelated), [Issue::MissingEndpoint]);
    let unknown = told(Some(LocalLogWrite), &[Row::File(&ResetMarker::Unknown)], &[COUNTERS]).unwrap();
    assert_eq!(issues(&unknown), [Issue::UnknownReset]);
    let since = ResetMarker::Generation("one".into());
    let file = told(Some(LocalLogWrite), &[Row::File(&since)], &[COUNTERS]).unwrap();
    assert_eq!(issues(&file), [Issue::FileCounterIdentityUnavailable]);
}

/// Each kind of work is told by its own counter, and time only once some was recorded.
#[test]
fn work_between_two_reads_is_told_by_its_own_counter() {
    let time = MeasurementValue::Real;
    let told = |waited: f64| {
        let before = [("time", time(1.0)), ("full", COUNT(1)), ("writes", COUNT(5))];
        let after = [("time", time(1.0 + waited)), ("full", COUNT(3)), ("writes", COUNT(9))];
        let report = between(LocalLogWrite, &before, &after);
        report.context_summaries.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let work = [
        t!("view.commit_pipeline.interval.work.buffer", count = "2".to_owned()),
        t!("view.commit_pipeline.interval.work.write", count = "4".to_owned()),
    ];
    assert_eq!(told(0.0), work);
    let timed = told(250.0);
    assert_eq!((timed.len(), &timed[..2]), (3, &work[..]));
    assert!(timed[2].contains("250 ms"), "{}", timed[2]);
}

/// Writes that a full buffer caused are worth a look wherever the log itself was the wait.
#[test]
fn a_full_buffer_is_looked_into_where_the_log_waits() {
    let looked = |stage, full: u64| {
        let report = between(
            stage,
            &[("full", COUNT(1)), ("writes", COUNT(5))],
            &[("full", COUNT(1 + full)), ("writes", COUNT(9))],
        );
        let buffer = t!("view.commit_pipeline.interval.action.buffer");
        let write = t!("view.commit_pipeline.interval.action.write");
        (report.investigation.contains(&buffer), report.investigation.contains(&write))
    };
    assert_eq!(looked(LocalLogWrite, 2), (true, true));
    assert_eq!(looked(LocalLogWrite, 0), (false, true));
    assert_eq!(looked(LogSpaceReuse, 2), (false, false));
}
