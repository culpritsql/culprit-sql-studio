use super::{super::tests::page, *};
use culprit_model::{NativeQueryIdentity, plan::DefinitionPayload};
use culprit_protocol::saved_scan::StatementRow;

const SCOPE: [&str; 2] = ["database-1", "made-up"];

fn work(calls: f64, elapsed_ms: f64) -> RecordedWork {
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() }
}

/// Two statements ran in each part, and three others of which there's only the sum.
fn report(parts: &[(&str, &str)]) -> LoggedWork {
    let row = |row: usize| StatementRow {
        id: row.to_string(),
        identity: NativeQueryIdentity { query_id: row.to_string(), qualifiers: BTreeMap::new() },
        sql: DefinitionPayload::for_native_display(format!("SELECT {row}")),
        row,
    };
    let part = |(from, until): &(&str, &str)| LoggedPart {
        interval: TelemetryInterval {
            native_id: format!("{from}/{until}"),
            from: format!("2030-05-06T{from}:00Z"),
            until: format!("2030-05-06T{until}:00Z"),
        },
        listed: vec![work(2.0, 500.0), work(1.0, 40.0)],
        others: 3,
        work_of_others: work(4.0, 60.0),
    };
    LoggedWork { statements: vec![row(0), row(1)], parts: parts.iter().map(part).collect() }
}

/// What an earlier report had of the hour in which the interval began.
fn saved(from: &str, until: &str) -> HourPage {
    let interval = &report(&[(from, until)]).parts[0].interval;
    let PartOfHour { hour, covered, .. } = part_of_hour(interval).unwrap();
    HourPage { hour, ..page(1, covered, &[]) }
}

fn new(logged: &LoggedWork, saved: Vec<HourPage>) -> Option<(String, RecordedInterval<'_>)> {
    let saved = EarlierPages { hours: saved, ..EarlierPages::default() };
    let new = not_read_before(logged, Some(&saved), SCOPE)?;
    let TelemetryInterval { from, until, .. } = &new.whole.interval;
    Some((format!("{}-{}", &from[11..16], &until[11..16]), new))
}

#[test]
fn a_part_that_two_reports_have_counts_once() {
    let logged = report(&[("04:40", "04:45"), ("04:45", "04:50")]);
    let (when, first) = new(&logged, vec![]).unwrap();
    assert_eq!(when, "04:40-04:50");
    assert_eq!((first.whole.work.calls, first.whole.work.elapsed_ms), (14.0, Some(1_200.0)));

    let (when, second) = new(&logged, vec![saved("04:40", "04:45")]).unwrap();
    assert_eq!(when, "04:45-04:50");
    assert_eq!((second.whole.work.calls, second.whole.work.elapsed_ms), (7.0, Some(600.0)));
    let listed: Vec<_> = second.queries.iter().map(|query| (query.text, query.work.elapsed_ms)).collect();
    assert_eq!(listed, [(Some("SELECT 0"), Some(500.0)), (Some("SELECT 1"), Some(40.0))]);

    assert!(new(&logged, vec![saved("04:40", "04:50")]).is_none(), "nothing happened that isn't known");
    let others = ["database-2", "database-1"].map(|scope| {
        let source = if scope == "database-1" { "other-log" } else { "made-up" };
        HourPage { scope: scope.into(), source: source.into(), ..saved("04:40", "04:50") }
    });
    assert_eq!(new(&logged, others.into()).unwrap().0, "04:40-04:50", "these pages are about something else");
}

#[test]
fn a_report_adds_to_one_hour_only_and_the_next_one_adds_the_rest() {
    let logged = report(&[("04:50", "04:55"), ("04:55", "05:00"), ("05:00", "05:05")]);
    assert_eq!(new(&logged, vec![]).unwrap().0, "04:50-05:00");
    assert_eq!(new(&logged, vec![saved("04:50", "04:55")]).unwrap().0, "04:55-05:00");
    assert_eq!(new(&logged, vec![saved("04:50", "05:00")]).unwrap().0, "05:00-05:05");
    let gap = vec![saved("04:55", "05:00")];
    assert_eq!(new(&logged, gap).unwrap().0, "04:50-04:55", "the part after it is known");
}

/// One of them can have done all of what the others did, and the same ones can have run in each part.
#[test]
fn the_work_of_the_others_is_in_the_whole_and_can_be_of_one_statement() {
    let logged = report(&[("04:40", "04:45"), ("04:45", "04:50")]);
    let others = whole_report(&logged).unwrap().unlisted.unwrap();
    assert_eq!((others.statements, &others.work, &others.highest), (3, &work(8.0, 120.0), &work(8.0, 120.0)));
    assert_eq!(others.unidentified, RecordedWork::nothing(), "they are none of the listed ones");

    let mut alone = logged.clone();
    alone.parts.iter_mut().for_each(|part| (part.others, part.work_of_others) = (0, RecordedWork::nothing()));
    let whole = whole_report(&alone).unwrap();
    assert!(whole.unlisted.is_none());
    assert_eq!(whole.whole.work, work(6.0, 1_080.0));
    assert!(whole_report(&LoggedWork { parts: vec![], ..alone }).is_none());
}
