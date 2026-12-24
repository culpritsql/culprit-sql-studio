//! Which file rows add up to a total for the database.
use super::{File, Read, Row, explain};
use crate::{authority::fixture, pressure_checks::allocation::FILE_CAPACITY_SOURCE};
use culprit_model::{
    Counter, ErrorCode, SourceState, StateSourceCoverage, error_detail::CollectionStop, file_kind::FileKind,
};
use culprit_protocol::{CollectionTarget, ObservationReadContext, SourcePartition};

const AT: &str = "2026-10-01T12:00:01Z";
const PAGE: u64 = 8192;

fn file(kind: FileKind, pages: u64, used: Option<u64>) -> File<'static> {
    File {
        kind,
        observed_at: AT,
        database_id: "7",
        allocated_size: true,
        size_pages: Counter::new(pages),
        used_pages: used.map(Counter::new),
    }
}

struct Census {
    target: CollectionTarget,
    context: ObservationReadContext,
    source: StateSourceCoverage,
    rows: Vec<Row<'static>>,
}

/// Two data files, a log and one other file, all of them read.
fn census() -> Census {
    let (context, _) = fixture::local();
    let rows = vec![
        Row::File(file(FileKind::Data, 100, Some(40))),
        Row::File(file(FileKind::Data, 20, Some(20))),
        Row::File(file(FileKind::Log, 30, None)),
        Row::File(file(FileKind::Other, 5, None)),
        Row::WritableDataFilegroups { observed_at: AT },
    ];
    Census {
        target: context.target.clone(),
        context: ObservationReadContext::Native { context: Box::new(context) },
        source: StateSourceCoverage::collected(FILE_CAPACITY_SOURCE.into(), rows.len() as u32),
        rows,
    }
}

/// The allocated and used bytes of the data files and the allocated bytes of the log, where there is a total.
type Sizes = (Option<u64>, Option<u64>, Option<u64>);

fn sizes(change: impl FnOnce(&mut Census)) -> Option<Sizes> {
    let mut census = census();
    change(&mut census);
    let Census { target, context, source, rows } = &mut census;
    let read = Read { target, context, source, rows: std::mem::take(rows) };
    let summary = explain(&read);
    let totals = read.totals();
    if let Some(summary) = summary {
        assert_eq!(summary.source_state == SourceState::Collected, totals.is_some());
        assert_eq!(summary.data_file_count, totals.as_ref().map(|totals| totals.data_files));
        let used = totals.as_ref().and_then(|totals| totals.data_used_bytes);
        assert_eq!(summary.data_used_bytes, used.map(String::from));
    }
    totals.map(|totals| {
        let [data, used, log] =
            [totals.data_allocated_bytes, totals.data_used_bytes, totals.log_catalog_allocated_bytes]
                .map(|bytes| bytes.map(Counter::get));
        (data, used, log)
    })
}

const ALL: Option<Sizes> = Some((Some(120 * PAGE), Some(60 * PAGE), Some(30 * PAGE)));

#[test]
fn every_file_of_the_database_is_counted_once() {
    let census = census();
    let read = Read { target: &census.target, context: &census.context, source: &census.source, rows: census.rows };
    let totals = read.totals().unwrap();
    assert_eq!((totals.data_files, totals.log_files, totals.other_files, totals.database_id), (2, 1, 1, "7"));
    assert_eq!(sizes(|_| {}), ALL);
}

#[test]
fn a_read_that_missed_a_file_has_no_total() {
    assert_eq!(sizes(|census| census.source.records += 1), None, "a row is missing");
    assert_eq!(sizes(|census| census.source.complete_scope = false), None);
    assert_eq!(sizes(|census| census.source.state = SourceState::Partial), None);
    assert_eq!(sizes(|census| census.source.error_code = Some(ErrorCode::PermissionDenied)), None);
    assert_eq!(sizes(|census| census.source.stopped = Some(CollectionStop::RowLimit)), None);
    assert_eq!(sizes(|census| census.source.source = "another read".into()), None);
    assert_eq!(sizes(|census| census.rows[4] = Row::Other), None);
    let nothing = |census: &mut Census| {
        census.rows.clear();
        census.source.records = 0;
    };
    assert_eq!(sizes(nothing), None);
}

#[test]
fn files_of_another_moment_or_database_are_not_added() {
    let changed = |change: fn(&mut File<'static>)| {
        sizes(|census| {
            let Row::File(file) = &mut census.rows[1] else { unreachable!() };
            change(file);
        })
    };
    assert_eq!(changed(|file| file.database_id = "8"), None);
    assert_eq!(changed(|file| file.observed_at = "2026-10-01T12:00:02Z"), None);
    assert_eq!(changed(|file| file.observed_at = "2026-10-01T14:00:01+02:00"), ALL, "the same moment");
    let filegroups = Row::WritableDataFilegroups { observed_at: "2026-10-01T12:00:02Z" };
    assert_eq!(sizes(|census| census.rows[4] = filegroups), None);
}

#[test]
fn a_total_belongs_to_one_known_database() {
    let unqualified = |census: &mut Census| {
        let ObservationReadContext::Native { context } = &mut census.context else { unreachable!() };
        let SourcePartition::InstanceLocal { member, .. } = &mut context.partition else { unreachable!() };
        *member = None;
    };
    assert_eq!(sizes(unqualified), None);
    let azure = |census: &mut Census| {
        let ObservationReadContext::Native { context } = &mut census.context else { unreachable!() };
        context.partition = SourcePartition::Target;
    };
    assert_eq!(sizes(azure), ALL, "the target itself is the database");
    let shared = |census: &mut Census| {
        let (context, _) = fixture::local();
        let SourcePartition::InstanceLocal { member: Some(member), .. } = context.partition else { unreachable!() };
        census.target = CollectionTarget::Shared(member);
    };
    assert_eq!(sizes(shared), None);
}

/// A quantity that one file doesn't have is unknown for all of them. The others stay.
#[test]
fn one_unknown_size_leaves_that_total_open() {
    let changed = |row: usize, change: fn(&mut File<'static>)| {
        let found = sizes(|census| {
            let Row::File(file) = &mut census.rows[row] else { unreachable!() };
            change(file);
        });
        let (data, used, log) = found.unwrap();
        (data.is_some(), used.is_some(), log.is_some())
    };
    assert_eq!(changed(0, |file| file.used_pages = None), (true, false, true));
    assert_eq!(changed(0, |file| file.used_pages = Some(Counter::new(100))), (true, true, true), "full");
    assert_eq!(changed(0, |file| file.used_pages = Some(Counter::new(101))), (true, false, true), "more than it has");
    assert_eq!(changed(0, |file| file.size_pages = Counter::new(0)), (false, true, true));
    assert_eq!(changed(0, |file| file.allocated_size = false), (false, true, true), "a snapshot's largest size");
    assert_eq!(changed(2, |file| file.size_pages = Counter::new(0)), (true, true, false));
}
