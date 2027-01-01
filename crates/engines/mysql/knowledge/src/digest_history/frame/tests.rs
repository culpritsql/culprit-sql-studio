use super::*;
use crate::digest_history::tests::{reading, regression};
use culprit_model::{
    DatabaseIdentity, NativeIdentity, ResetMarker, SharedResourceIdentity, SharedResourceKind, UtcInstant,
    native_counters::MeasurementValue, runtime_measurement::StatementCounter,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

/// The reads come every five minutes, and one takes two seconds.
fn context(minute: u32) -> NativeReadContext {
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("server"),
        native: NativeIdentity::new("uuid"),
    };
    NativeReadContext {
        target: CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "shop", "server", 3306, None)),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("process".into()) },
        observed_from: format!("2020-01-01T06:{minute:02}:00Z"),
        observed_until: format!("2020-01-01T06:{minute:02}:02Z"),
        database_writable: Some(true),
    }
}

/// `(digest, minute in which the server saw it first, rows that it has changed since then)`
type Changed = (char, u32, Option<u64>);

const LONG_KNOWN: u32 = 0;

fn frame(minute: u32, digests: &[Changed]) -> MysqlDigestFrame {
    let context = context(minute);
    let one = reading(u64::from(minute / 5), 1, 1);
    let sample = |&(digest, first_seen, changed): &Changed| {
        let first_seen = UtcInstant::parse(&format!("2020-01-01T06:{first_seen:02}:30Z")).unwrap();
        let born = first_seen.datetime().timestamp_micros().to_string();
        let counted = |counter: DigestCounter, total: u64| {
            let (key, unit) = counter.metric();
            StatementCounter { key, unit, total: MeasurementValue::Integer(Counter::new(total)) }
        };
        let mut totals = vec![counted(DigestCounter::Executions, 9), counted(DigestCounter::ElapsedPicoseconds, 9)];
        totals.extend(changed.map(|rows| counted(DigestCounter::RowsAffected, rows)));
        StatementCounterSample {
            member: None,
            identity: NativeQueryIdentity {
                query_id: digest.to_string().repeat(32),
                qualifiers: [("schema".into(), "shop".into()), ("first_seen_us".into(), born)].into(),
            },
            scope: MeasurementScope::Database,
            observed_at: UtcInstant::parse(&context.observed_from).unwrap(),
            reset: ResetMarker::Unknown,
            totals,
            distributions: vec![],
        }
    };
    let samples: Vec<_> = digests.iter().map(sample).collect();
    let rows =
        samples.iter().map(|sample| DigestOriginal { source: MYSQL_DIGEST_SOURCE, sample, reference: &one.reference });
    let sources = [StateSourceCoverage::collected(MYSQL_DIGEST_SOURCE.into(), digests.len() as u32)];
    let frame = MysqlDigestFrame::from_capture(&context, &sources, rows).unwrap();
    assert_eq!(frame.rows.len(), digests.len());
    frame
}

fn waited(from: &str, until: &str) -> ObservationBounds {
    ObservationBounds::new(&format!("2020-01-01T06:{from}Z"), &format!("2020-01-01T06:{until}Z")).unwrap()
}

/// The statement, its rows, all rows and the seconds that the two reads enclose.
fn most(
    now: &MysqlDigestFrame,
    before: &[&MysqlDigestFrame],
    during: ObservationBounds,
) -> Option<(char, u64, u64, u64)> {
    let most = now.changed_most_rows(before, during)?;
    Some((most.statement.query_id.chars().next()?, most.rows, most.of_all, most.during.duration()?.as_secs()))
}

#[test]
fn the_statement_that_changed_the_most_rows_is_named_from_the_reads_that_enclose_the_wait() {
    let start = frame(5, &[('a', LONG_KNOWN, Some(9_000)), ('b', LONG_KNOWN, Some(100))]);
    let middle = frame(10, &[('a', LONG_KNOWN, Some(9_000)), ('b', LONG_KNOWN, Some(800))]);
    let end = frame(15, &[('a', LONG_KNOWN, Some(9_100)), ('b', LONG_KNOWN, Some(1_000))]);
    let reads = [&start, &middle];
    // It has changed the most since the server began to count, but not in this time.
    assert_eq!(most(&end, &reads, waited("07:00", "12:00")), Some(('b', 900, 1_000, 598)));
    // The nearest two reads are enough if the wait lies between them.
    assert_eq!(most(&end, &reads, waited("11:00", "14:00")), Some(('b', 200, 300, 298)));
    assert_eq!(most(&middle, &[&start], waited("06:00", "09:00")), Some(('b', 700, 700, 298)));
    // Before the first read, during it, or after the last one began.
    for (from, until) in [("04:00", "09:00"), ("05:01", "09:00"), ("12:00", "15:01")] {
        assert_eq!(most(&end, &reads, waited(from, until)), None, "{from} to {until}");
    }
}

#[test]
fn nobody_is_named_unless_one_statement_changed_more_than_half_of_the_rows() {
    let earlier = frame(5, &[('a', LONG_KNOWN, Some(0)), ('b', LONG_KNOWN, Some(0)), ('c', LONG_KNOWN, Some(0))]);
    let changed = |digests: &[Changed]| {
        most(&frame(10, digests), &[&earlier], waited("06:00", "09:00"))
            .map(|(digest, rows, of_all, _)| (digest, rows, of_all))
    };
    let known = |digest, rows| (digest, LONG_KNOWN, Some(rows));
    assert_eq!(changed(&[known('a', 50), known('b', 30), known('c', 20)]), None, "exactly half");
    assert_eq!(changed(&[known('a', 51), known('b', 30), known('c', 19)]), Some(('a', 51, 100)));
    assert_eq!(changed(&[known('a', 0), known('b', 0)]), None, "nobody changed anything");
    assert_eq!(changed(&[known('a', 51), ('b', LONG_KNOWN, None)]), None, "the server doesn't say what one did");
}

#[test]
fn a_statement_without_an_earlier_reading_is_named_only_if_the_server_saw_it_first_in_this_time() {
    let earlier = frame(5, &[('a', LONG_KNOWN, Some(10))]);
    let changed = |first_seen, rows| {
        let now = frame(10, &[('a', LONG_KNOWN, Some(20)), ('d', first_seen, Some(rows))]);
        most(&now, &[&earlier], waited("06:00", "09:00")).map(|(digest, rows, of_all, _)| (digest, rows, of_all))
    };
    assert_eq!(changed(6, 90), Some(('d', 90, 100)));
    assert_eq!(changed(LONG_KNOWN, 90), None, "the earlier read had no room for it, so nobody knows when it did that");
    assert_eq!(changed(LONG_KNOWN, 9), Some(('a', 10, 19)), "even if it did all of that now, it's less");
}

#[test]
fn reads_of_a_server_that_restarted_or_counts_anew_name_nobody() {
    let earlier = frame(5, &[('a', LONG_KNOWN, Some(10))]);
    let now = frame(10, &[('a', LONG_KNOWN, Some(500))]);
    let during = waited("06:00", "09:00");
    assert_eq!(most(&now, &[&earlier], during), Some(('a', 490, 490, 298)));
    let mut restarted = now.clone();
    restarted.context.partition = match restarted.context.partition {
        SourcePartition::InstanceLocal { member, .. } => {
            SourcePartition::InstanceLocal { member, epoch: Some("another process".into()) }
        }
        SourcePartition::Target => unreachable!("the reads know their server"),
    };
    assert_eq!(most(&restarted, &[&earlier], during), None);
    let emptied = frame(10, &[('a', LONG_KNOWN, Some(4))]);
    assert_eq!(most(&emptied, &[&earlier], during), None, "a counter that went back proves nothing");
}

#[test]
fn a_slower_statement_is_proven_only_by_the_three_reads_that_counted_it() {
    let counted = regression();
    let read = |minute: u32, reading: &MysqlDigestReading| {
        let counted = Counted { digest: counted.digest.clone(), reading: reading.clone(), changed_rows: None };
        let rows = [(counted.digest.statement_counter_key().unwrap(), counted)].into();
        MysqlDigestFrame { context: context(minute), rows }
    };
    let (start, middle, end) = (read(5, &counted.start), read(10, &counted.middle), read(15, &counted.end));
    let found = end.regressions(&start, &middle);
    assert_eq!(found, [counted]);
    assert!(end.authenticates(&start, &middle, &found[0]));

    let of_another_read: [fn(&mut MysqlDigestRegression); 3] = [
        |found| found.start = reading(1, 99, 99),
        |found| found.middle = reading(2, 120, 121),
        |found| found.end = reading(3, 131, 171),
    ];
    for (place, change) in of_another_read.into_iter().enumerate() {
        let mut other = found[0].clone();
        change(&mut other);
        assert!(other.is_valid() && !end.authenticates(&start, &middle, &other), "reading {place}");
    }
}

#[test]
fn a_read_knows_the_server_that_it_is_from() {
    let read = frame(5, &[]);
    let server = context(5).partition.member().unwrap().telemetry_id().unwrap();
    assert!(read.is_read_on(&server) && !read.is_read_on("another server"));
}
