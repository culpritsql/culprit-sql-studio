//! Which numbered keys can run out: sequences near their end, and 32-bit keys of large tables.
use super::*;
use culprit_check_kit::outlook::{EarlierLevel, EarlierLevels};
use culprit_check_kit::test_support::{
    ScanFixture, findings,
    profile::{PROFILE, capabilities},
};
use culprit_model::{Profile, finding::Finding, ledger::UtcHour, profile::CapabilityProfile};

const ANY_INTEGER: CapabilityProfile =
    CapabilityProfile { enforces_integer_column_bounds: false, ..capabilities(false) };
static UNBOUNDED: Profile = Profile { capabilities: &ANY_INTEGER, ..PROFILE };

fn sequence(table: Option<&str>, current: &str) -> SequenceCapacity {
    SequenceCapacity {
        name: "app.numbers".into(),
        table: table.map(str::to_owned),
        current: current.into(),
        increment: "1".into(),
        minimum: "0".into(),
        maximum: "1000000".into(),
        cycles: false,
        allocated: false,
    }
}

fn found(scan: ScanFixture, sequences: Vec<SequenceCapacity>, index_catalog: bool) -> Vec<Finding> {
    let fixture = scan.admit();
    let evidence = CapacityEvidence { sequences, partitions: Vec::new(), index_catalog };
    findings(&fixture, &SequenceCapacityDiagnosis::bind(fixture.contributed(evidence)))
}

/// 200 million events keyed by a 32-bit number.
fn events(
    profile: &'static Profile,
    data_type: &str,
    columns: &[&str],
    change: impl FnOnce(&mut IndexStat),
) -> ScanFixture {
    ScanFixture::of(profile)
        .table("events", |table| table.rows = Some(200_000_000.0))
        .table("other", |_| {})
        .index("other", "other_pk", &["id"], |index| index.is_primary_key = true)
        .column("other", "id", "int")
        .column("events", "note", "int")
        .column("events", "id", data_type)
        .index("events", "events_note", &["note"], |_| {})
        .index("events", "events_pk", columns, |index| {
            index.is_primary_key = true;
            change(index);
        })
}

fn keys(scan: ScanFixture) -> Vec<String> {
    found(scan, Vec::new(), true).into_iter().map(|finding| finding.id.as_str().to_owned()).collect()
}

/// Only the policy of an engine decides which check reports its partitions. Another ability of it says nothing about that.
#[test]
fn every_partition_that_the_engine_hands_over_is_reported() {
    static VACUUMS: CapabilityProfile =
        CapabilityProfile { supports_vacuum_and_not_valid_constraints: true, ..capabilities(false) };
    static WITH_VACUUM: Profile = Profile { capabilities: &VACUUMS, ..PROFILE };
    let partition = culprit_check_kit::partition_tail::ExpiringPartition {
        parent: "app.events".into(),
        parts: 12,
        last_part: "app.events_2026_12".into(),
        bound_literal: "2027-01-01".into(),
        days_remaining: 3.0,
        severity: Severity::High,
    };
    for profile in [&PROFILE, &WITH_VACUUM] {
        let fixture = ScanFixture::of(profile).admit();
        let evidence =
            CapacityEvidence { sequences: Vec::new(), partitions: vec![partition.clone()], index_catalog: true };
        let found = findings(&fixture, &SequenceCapacityDiagnosis::bind(fixture.contributed(evidence)));
        assert!(matches!(found.as_slice(), [one] if one.severity == Severity::High), "{found:?}");
    }
}

const KEY: &str = "sequence-capacity:int32-pk:app.events.id";

/// Only a table's own single numbered key bounds how many rows it can take.
#[test]
fn a_large_table_is_bounded_by_its_own_integer_key() {
    let plain = |data_type| keys(events(&PROFILE, data_type, &["id"], |_| {}));
    assert_eq!(plain("int"), [KEY]);
    assert_eq!(plain("Integer"), [KEY]);
    assert_eq!(plain("int(11)"), [KEY]);
    assert!(plain("bigint").is_empty() && plain("int unsigned").is_empty());
    assert_eq!(keys(events(&PROFILE, "int", &["id DESC"], |_| {})), [KEY]);
    assert!(keys(events(&PROFILE, "int", &["id", "day"], |_| {})).is_empty(), "a second column makes more keys");
    assert!(keys(events(&PROFILE, "int", &["id"], |index| index.is_primary_key = false)).is_empty());
    assert!(keys(events(&UNBOUNDED, "int", &["id"], |_| {})).is_empty(), "this engine stores any integer");
    let read = |index_catalog| found(events(&PROFILE, "int", &["id"], |_| {}), Vec::new(), index_catalog).len();
    assert_eq!((read(true), read(false)), (1, 0));
    let partition = events(&PROFILE, "int", &["id"], |_| {})
        .with(|fields| fields.tables[0].partition_of = Some("app.all_events".into()));
    assert!(keys(partition).is_empty());
}

/// The sequence that fills the key says exactly how much is left.
#[test]
fn a_key_with_a_sequence_is_judged_by_the_sequence() {
    let named = |table| found(events(&PROFILE, "int", &["id"], |_| {}), vec![sequence(Some(table), "10")], true).len();
    assert_eq!([named("app.events"), named("APP.EVENTS"), named("events"), named("app.other")], [0, 0, 0, 1]);
}

#[test]
fn a_sequence_is_reported_near_its_end() {
    let severity = |current: &str| {
        found(ScanFixture::healthy(), vec![sequence(None, current)], true).first().map(|finding| finding.severity)
    };
    assert_eq!(severity("989999"), None);
    assert_eq!(severity("990000"), Some(Severity::Medium), "ten thousand steps");
}

/// A saved list of sequences comes without tables and indexes. It still says which sequence is near its end.
#[test]
fn a_sequence_is_judged_without_the_tables_and_indexes() {
    use culprit_check_kit::evidence::requirements::assess_in;
    use culprit_model::{SourceState, check_evidence::CheckEvidence, coverage::sources, engine_access::EngineAccess};

    let evidence = |read: &[(&'static str, SourceState)]| {
        let fixture = ScanFixture::healthy().with(|fields| fields.tables.clear());
        let fixture = read.iter().fold(fixture, |fixture, (source, state)| fixture.source(source, *state)).admit();
        assess_in(DECLARATION.requires, fixture.base(), EngineAccess::admitted(fixture.engine()))
    };
    let empty = (sources::SEQUENCE_CAPACITY, SourceState::Empty);
    let unread = |source| (source, SourceState::Unavailable);
    assert!(matches!(evidence(&[empty, unread(sources::INDEXES)]), CheckEvidence::Insufficient(_)));
    let nothing = [unread(sources::SEQUENCE_CAPACITY), unread(sources::INDEXES), unread(sources::TABLES)];
    assert!(matches!(evidence(&nothing), CheckEvidence::Unavailable(_)));

    let near = found(ScanFixture::healthy(), vec![sequence(None, "990000")], false);
    assert_eq!(near.len(), 1);
}

/// A sequence that has given out `now` of its million numbers, `per_day` of them on each of the last 30 days.
fn growing(now: u32, per_day: u32) -> Vec<Finding> {
    let fixture = ScanFixture::healthy().admit();
    let noon = UtcHour::containing(&fixture.base().fields().taken_at);
    let level = |days: u32| {
        let last = f64::from(now) - f64::from(days * per_day);
        EarlierLevel { at: noon.earlier(i64::from(days) * 24), last, highest: last }
    };
    let limit = CauseSubject::Limit { limit: "sequence".into(), of: Some("app.numbers".into()) };
    let fixture =
        fixture.with_earlier_levels(EarlierLevels::new(noon, [(limit, (1..=30).map(level).collect())].into()));
    let evidence = CapacityEvidence {
        sequences: vec![sequence(None, &now.to_string())],
        partitions: Vec::new(),
        index_catalog: true,
    };
    findings(&fixture, &SequenceCapacityDiagnosis::bind(fixture.contributed(evidence)))
}

#[test]
fn a_sequence_is_reported_as_long_before_its_end_as_a_new_type_takes() {
    let said = |now, per_day| growing(now, per_day).pop().map(|finding| (finding.title.clone(), finding.severity));
    let title = |days: &str| format!("app.numbers reaches its numeric limit in {days}");
    assert_eq!(said(600_000, 10_000), Some((title("about 40 days"), Severity::Low)));
    assert_eq!(said(700_000, 10_000), Some((title("about 30 days"), Severity::Medium)));
    assert_eq!(said(600_000, 4_000), None, "100 days are enough time");
    assert_eq!(said(600_000, 0), None);
    let summary = growing(600_000, 10_000).pop().unwrap().summary;
    assert!(summary.ends_with("At the speed of the last 30 days, nothing is left in about 40 days."), "{summary}");
}
