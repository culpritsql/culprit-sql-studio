use super::*;
use crate::test_capture::{Row, crowded_table, failed_insert, family, full_disk, moment, row, saved};
use crate::{
    evidence::SCAN_OBSERVATION_SOURCE,
    reads::{DeclaredCapture, disk_space::DiskSpace},
};
use culprit_model::{CaptureIdentity, SourceState, coverage::UnreadLog, plan::DefinitionPayload};
use culprit_protocol::own_rows::test_support::SavedRead;
use std::convert::Infallible;

/// What a scan without a server gets from a read of the system tables that found these rows.
fn scan(rows: &[Row]) -> Result<ScanParts<ClickhouseFact, ClickhouseParts>> {
    scan_of(rows, &saved(rows))
}

fn scan_of(rows: &[Row], source: &SavedRead<Infallible>) -> Result<ScanParts<ClickhouseFact, ClickhouseParts>> {
    let identity = CaptureIdentity { observation_id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(), revision: None };
    system_tables(&SavedCapture {
        identity: &identity,
        source,
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    })
}

#[test]
fn a_saved_read_of_the_system_tables_gives_its_statements_and_its_troubles_to_the_scan() {
    let rows =
        [failed_insert(), family("41", "INSERT INTO events SELECT 1"), full_disk(), family("42", "SELECT 1")].map(row);
    let parts = scan(&rows).unwrap();

    let workload = parts.workload.unwrap();
    assert_eq!(workload.workload.queries.iter().map(|query| &*query.id).collect::<Vec<_>>(), ["41", "42"]);
    assert_eq!(workload.costs.iter().map(|(position, _)| *position).collect::<Vec<_>>(), [0, 1]);
    // Each statement and each trouble leads back to its own row.
    let statements: Vec<_> = parts.statements.iter().map(|one| (&*one.id, one.row)).collect();
    assert_eq!(statements, [("41", 1), ("42", 3)]);
    let DefinitionPayload::Available { text, .. } = &parts.statements[0].sql else { panic!("no text") };
    assert_eq!(text, "INSERT INTO events SELECT ?");
    let points: Vec<_> = rows.iter().map(|row| row.fact.observation().unwrap()).collect();
    let about = [(points[0].incident_subject().unwrap(), 0), ("node:default".to_owned(), 2)];
    assert_eq!(parts.about, about);
    let observed: Vec<_> = parts.observed.iter().map(|one| (one.source, one.fact.observation().unwrap())).collect();
    // The check looks at the row of the disk as it is, so that one has its own source.
    let sources =
        [SCAN_OBSERVATION_SOURCE, SCAN_OBSERVATION_SOURCE, DiskSpace::READ.source.name, SCAN_OBSERVATION_SOURCE];
    assert_eq!(observed, sources.into_iter().zip(points).collect::<Vec<_>>());
}

#[test]
fn a_finding_about_a_disk_or_about_the_parts_of_a_table_leads_to_its_saved_row() {
    let about = scan(&[full_disk(), crowded_table()].map(row)).unwrap().about;
    assert_eq!(about, [("node:default".to_owned(), 0), ("node:events".to_owned(), 1)]);
}

#[test]
fn a_row_of_another_read_is_an_error_where_a_check_looks_at_the_rows() {
    let disks = DiskSpace::SAVED.checked;
    assert_eq!(checked_subject(disks, &full_disk()).unwrap().as_deref(), Some("node:default"));
    assert!(checked_subject(disks, &failed_insert()).is_err());
    assert_eq!(full_disk().in_a_scan(disks).unwrap().source, DiskSpace::READ.source.name);
    assert!(failed_insert().in_a_scan(disks).is_err());
}

#[test]
fn a_row_that_no_check_looks_at_by_itself_has_no_subject() {
    let failed = failed_insert();
    assert_eq!(checked_subject(checked(&row(failed.clone())), &failed).unwrap(), None);
    assert_eq!(failed.in_a_scan(None).unwrap().source, SCAN_OBSERVATION_SOURCE);
}

/// The checks ask for the timings of files, whatever the engine calls its read.
#[test]
fn the_minutes_of_a_node_say_how_long_its_local_disks_took_to_answer() {
    let minute = |at: &str, disk_reads, disk_read_us| {
        ClickHouseObservation::ActivityMinute(ClickHouseActivityMinute {
            node: "node".into(),
            database: "demo".into(),
            minute: moment(at) / 1_000_000,
            running_queries: 1,
            merges: 0,
            mutations: 0,
            replica_fetches: 0,
            disk_reads,
            disk_read_us,
            disk_read_bytes: disk_reads * 65_536,
        })
    };
    let rows = [
        row(full_disk()),
        row(minute("2026-01-02T03:02:00Z", 900, 27_000_000)),
        row(minute("2026-01-02T03:03:00Z", 600, 18_000_000)),
    ];
    let parts = scan(&rows).unwrap();
    let ScanSources::AsReadAnd(outcomes) = &parts.sources else { panic!("the checks know the timings by their name") };
    let [timings] = outcomes.as_slice() else { panic!("{outcomes:?}") };
    assert_eq!((timings.source.as_str(), timings.state), (DISK_TIMINGS.name, SourceState::Collected));
    let [disks] = parts.pressure.as_ref().unwrap().files.as_slice() else { panic!("{:?}", parts.pressure) };
    assert_eq!((disks.reads, disks.avg_read_ms()), (1_500.0, Some(30.0)));
    // The finding rests on every minute.
    let subject = culprit_check_kit::storage::storage_rows("", [(0, disks)]).remove(0).0;
    let rows: Vec<_> = parts.about.iter().filter(|(about, _)| *about == subject).map(|(_, row)| *row).collect();
    assert_eq!(rows, [1, 2]);

    let without = scan(&[row(full_disk())]).unwrap();
    assert!(without.pressure.is_none() && matches!(&without.sources, ScanSources::AsReadAnd(more) if more.is_empty()));
}

/// Each read can end somewhere else in its log. The disks come first in the header here.
#[test]
fn the_hours_of_a_report_reach_back_as_far_as_the_read_of_its_statements() {
    let rows = [row(full_disk())];
    let hours = |statements: Option<StateSourceCoverage>| {
        let mut source = saved(&rows);
        source.snapshot.sources.extend(statements);
        scan_of(&rows, &source).unwrap().logged.map(|work| work.parts.len())
    };
    let whole = StateSourceCoverage::collected(QueryFamilies::READ.source.name.into(), 0);
    let minute = UnreadLog::Before { time: "2026-01-02T03:03:00Z".into() };
    assert_eq!(hours(Some(whole.clone().with_unread_log(Some(minute)))), Some(0), "no full five minutes");
    assert_eq!(hours(Some(whole)), Some(2));
    assert_eq!(hours(None), None, "nobody read the log");
}

#[test]
fn a_row_of_another_node_or_with_another_key_refuses_the_whole_read() {
    let mut elsewhere = failed_insert();
    let ClickHouseObservation::Failure(failure) = &mut elsewhere else { unreachable!() };
    failure.node = "another node".into();
    assert!(scan(&[row(full_disk()), row(elsewhere)]).is_err());
    let renamed = Row { key: "another key".into(), ..row(failed_insert()) };
    assert!(scan(&[renamed]).is_err());
    assert!(scan(&[row(failed_insert()), row(failed_insert())]).is_err(), "one failure can't count twice");
}
