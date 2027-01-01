use super::*;
use crate::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_check_kit::{declared_incident::KnownCase, test_support::unsorted_in};
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{
    REPRESENTATION_VERSION, TelemetryStream, batch_id, derived_diagnosis::responsibility::Named,
    diagnostic_revision::NativeIncident,
};

const PS_PER_MS: u64 = 1_000_000_000;

fn recorded_in(source: &str) -> NativeRecordIdentity {
    NativeRecordIdentity::Operational { source: source.into(), key: "the-first-digest-of-the-record".into() }
}

/// The digest in a capture. There is one every five minutes, and the first is from 06:05:00.
pub(super) fn reading(capture: u64, calls: u64, elapsed_ms: u64) -> MysqlDigestReading {
    let observed_at = UtcInstant::parse(&format!("2020-01-01T06:{:02}:00Z", 5 * capture)).unwrap();
    let revision =
        CaptureRevision { outbox_id: "digest-fixture".into(), owner_epoch: "1".into(), sequence: capture.to_string() };
    let capture = CaptureIdentity { observation_id: format!("digests-{capture}"), revision: Some(revision) };
    let stream = TelemetryStream::OperationalSamples;
    MysqlDigestReading {
        observed_at,
        executions: Counter::new(calls),
        elapsed_picoseconds: Counter::new(elapsed_ms * PS_PER_MS),
        disk_tables: None,
        rows_examined: None,
        sort_merge_passes: None,
        lock_picoseconds: None,
        cpu_picoseconds: None,
        reference: DiagnosticEvidenceRef {
            origin: Default::default(),
            batch_id: batch_id(&capture.observation_id, stream).unwrap(),
            capture,
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream,
            native_key: recorded_in(MYSQL_DIGEST_SOURCE),
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        },
    }
}

/// Twenty runs of one millisecond, and then ten of five.
pub(super) fn regression() -> MysqlDigestRegression {
    MysqlDigestRegression {
        digest: NativeQueryIdentity {
            query_id: "0123456789abcdef0123456789abcdef".into(),
            qualifiers: [("schema".into(), "shop".into()), ("first_seen_us".into(), "1577836800000000".into())].into(),
        },
        start: reading(1, 100, 100),
        middle: reading(2, 120, 120),
        end: reading(3, 130, 170),
    }
}

#[test]
fn a_masked_title_names_the_digest_that_got_slower() {
    let title = regression().title();
    assert!(title.render().starts_with("Query digest 0123456789abcdef0123456789abcdef recorded"), "{}", title.render());
    assert_eq!(unsorted_in(&title), Vec::<String>::new());
}

#[test]
fn a_digest_got_slower_only_if_three_captures_have_counted_the_same_entry() {
    let is_slower = |change: &dyn Fn(&mut MysqlDigestRegression)| {
        let mut changed = regression();
        change(&mut changed);
        changed.is_valid()
    };
    assert!(is_slower(&|_| ()));
    assert!(!is_slower(&|found| found.end = reading(3, 130, 139)), "it doesn't take twice as long");
    let sources: [&dyn Fn(&mut MysqlDigestRegression); 3] = [
        &|found| found.start.reference.native_key = recorded_in("performance_schema.global_status"),
        &|found| found.middle.reference.native_key = recorded_in("performance_schema.global_status"),
        &|found| found.end.reference.native_key = recorded_in("performance_schema.global_status"),
    ];
    for from_elsewhere in sources {
        assert!(!is_slower(from_elsewhere), "counters of another source");
    }
    assert!(!is_slower(&|found| found.end.reference = found.start.reference.clone()), "one capture counted twice");

    let began = |second: u64| {
        let micros = (second * 1_000_000).to_string();
        is_slower(&move |found| drop(found.digest.qualifiers.insert("first_seen_us".into(), micros.clone())))
    };
    // MariaDB says only the second, so a new entry of the first capture's second can't be told from the old one.
    assert!(began(1_577_858_699) && !began(1_577_858_700));
}

/// Ten runs took 5 ms instead of 1. That's 40 ms more for all of them.
#[test]
fn the_counters_say_whether_a_digest_did_more_or_waited_for_locks() {
    type Kept = fn(&mut MysqlDigestReading) -> &mut Option<Counter>;
    let (locks, cpu): (Kept, Kept) = (|read| &mut read.lock_picoseconds, |read| &mut read.cpu_picoseconds);
    let rows: Kept = |read| &mut read.rows_examined;
    let with = |counter: Kept, totals: [u64; 3]| {
        let mut found = regression();
        let readings = [&mut found.start, &mut found.middle, &mut found.end];
        readings.into_iter().zip(totals).for_each(|(read, total)| *counter(read) = Some(Counter::new(total)));
        assert!(found.is_valid());
        let unsorted = found.recorded_details().iter().flat_map(unsorted_in).collect::<Vec<_>>();
        assert_eq!(unsorted, Vec::<String>::new());
        found.names()
    };
    let between = ObservationBounds::new("2020-01-01T06:10:00Z", "2020-01-01T06:15:00Z").unwrap();
    let waited = vec![Named::Statement(StatementPart::WaitedForLocks(between))];
    let own = vec![Named::Statement(StatementPart::DidTheWork)];
    assert_eq!(regression().names(), []);
    assert_eq!(with(locks, [0, 0, 20 * PS_PER_MS]), waited);
    assert_eq!(with(locks, [0, 0, 19 * PS_PER_MS]), []);
    assert_eq!(with(cpu, [0, 0, 20 * PS_PER_MS]), own);
    assert_eq!(with(rows, [100, 120, 160]), own, "four rows for each run, and it was one");
    assert_eq!(with(rows, [100, 120, 130]), []);
}

/// A record has the counters of many digests. The next read can have this one in another record.
#[test]
fn the_incident_of_a_slower_digest_opens_with_the_record_that_showed_it() {
    let another =
        NativeRecordIdentity::Operational { source: MYSQL_DIGEST_SOURCE.into(), key: "another-record".into() };
    let slower = MysqlDiagnosticIncident::MysqlDigestRegression { regression: Box::new(regression()) };
    let judged = |row: &NativeRecordIdentity| (slower.can_open_from(row), slower.accepts_identity(row));
    assert_eq!(judged(&recorded_in(MYSQL_DIGEST_SOURCE)), (true, true));
    assert_eq!(judged(&another), (false, true));
}
