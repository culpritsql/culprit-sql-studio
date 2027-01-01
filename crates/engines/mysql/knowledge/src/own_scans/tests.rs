use super::*;
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity,
    native_counters::{CounterUnit, NativeCounterSample},
    resources::SequenceCapacity,
};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription, own_rows::test_support::SavedRead,
    saved_scan::EarlierCapture,
};

const AT: &str = "2026-01-02T03:04:00Z";

struct Counted(ObservedSourceId, NativeCounterSet);

impl SavedRow for Counted {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.0, &self.1.identity.id, self.1.scope)
    }
    fn counters(&self) -> Option<&NativeCounterSet> {
        Some(&self.1)
    }
    fn sequence(&self) -> Option<&SequenceCapacity> {
        None
    }
}

/// A counter of the whole server. It has the same name as what it counts, unless `counter` says otherwise.
fn counted(source: &'static str, name: &str, counter: &str, value: u64) -> Counted {
    let scope = MeasurementScope::Server;
    let set = NativeCounterSet {
        identity: NativeIdentity::new(name),
        scope,
        counters: vec![NativeCounterSample::gauge(counter, value, CounterUnit::Count, scope, source, counter)],
        properties: Default::default(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    Counted(ObservedSourceId::new(source), set)
}

fn scan(rows: &[Counted]) -> ScanParts<Infallible, Infallible> {
    let read = |source: &str| {
        let own = rows.iter().filter(|row| row.0.as_str() == source).count() as u32;
        StateSourceCoverage::collected(source.into(), own)
    };
    let source = saved([GLOBAL_STATUS, INNODB_METRICS, WAITS].map(read).into(), rows.len());
    operational(&capture(&source, rows, None)).unwrap()
}

fn saved(sources: Vec<StateSourceCoverage>, records: usize) -> SavedRead<MysqlCaptureDataset> {
    SavedRead {
        target: DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 3306, None).into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: records as u32,
            sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

fn capture<'a, Own, Row>(
    source: &'a SavedRead<MysqlCaptureDataset>,
    rows: &'a [Row],
    before: Option<EarlierCapture<'a, Row>>,
) -> SavedCapture<'a, Own, SavedRead<MysqlCaptureDataset>, Row> {
    static IDENTITY: CaptureIdentity = CaptureIdentity { observation_id: String::new(), revision: None };
    SavedCapture {
        identity: &IDENTITY,
        source,
        scope: None,
        settings: &[],
        statements: None,
        before,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    }
}

#[test]
fn a_finding_about_a_group_rests_on_the_members_that_failed_or_on_all_of_a_small_group() {
    let member = |(id, state): (usize, &&str)| {
        let member = MysqlGroupMember {
            group_id: "group".into(),
            member_id: id.to_string(),
            address: None,
            channel: "group_replication_applier".into(),
            observed_at: AT.into(),
            state: state.to_string(),
            role: None,
            version: None,
        };
        let point = MysqlGroupReplicationPoint::Member(Box::new(member));
        MysqlFact::<Infallible, Infallible, Infallible>::MysqlGroupReplication(Box::new(point))
    };
    let rests_on = |states: &[&str]| {
        let rows: Vec<_> = states.iter().enumerate().map(member).collect();
        let read = StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), rows.len() as u32);
        let source = saved(vec![read], rows.len());
        let before = EarlierCapture { rows: rows.iter().collect(), complete: true };
        group::<_, _, _, _, Counted>(&capture(&source, &rows, Some(before))).unwrap().about_the_server
    };
    assert_eq!(rests_on(&["ONLINE", "ERROR", "ONLINE"]), [1]);
    assert!(rests_on(&["ONLINE", "ONLINE", "ONLINE"]).is_empty());
    assert_eq!(rests_on(&["ONLINE", "ONLINE"]), [0, 1], "it can't lose one");
}

/// None of these findings is about a table or a file that would lead to its rows.
#[test]
fn a_finding_about_the_whole_server_rests_on_the_counters_that_its_check_judges() {
    let status = |name, value| counted(GLOBAL_STATUS, name, name, value);
    let rows = [
        status("Questions", 1_000_000),
        status("Uptime", 864_000),
        status("Innodb_row_lock_waits", 5_000),
        status("Innodb_row_lock_time", 9_000_000),
        counted(WAITS, METADATA_LOCKS, "wait-time", 1),
        counted(WAITS, "wait/io/table/sql/handler", "wait-time", 1),
        counted(INNODB_METRICS, INNODB_HISTORY_LENGTH, INNODB_HISTORY_LENGTH, 5_000_000),
        // The same name in another source counts something else.
        counted(WAITS, "Uptime", "wait-time", 1),
    ];
    let parts = scan(&rows);
    let rows_of = |check: &str| {
        let own = parts.about_a_check.iter().filter(|(judge, _)| *judge == check);
        own.map(|(_, position)| *position).collect::<Vec<_>>()
    };
    assert_eq!(rows_of(MysqlCheck::RowLockWaits.name()), [1, 2, 3]);
    assert_eq!(rows_of(MysqlCheck::MetadataLockWaits.name()), [1, 4]);
    assert_eq!(rows_of(SharedCheck::HeldCleanup.name()), [6]);
    assert_eq!(parts.about_a_check.len(), 6);
    assert!(parts.about.is_empty());
}

/// So nobody files a counter under a check that never sees its source.
#[test]
fn a_check_rests_only_on_counters_of_a_source_that_it_judges() {
    for (source, counter, checks) in JUDGED_COUNTERS {
        let decided = DECIDED.iter().find(|(decided, _)| decided == source).map(|(_, rows)| rows);
        let Some(RowUse::Judged(judges)) = decided else { panic!("no check judges {source}") };
        // The status says how long every other counter has counted.
        let judges = checks.iter().all(|check| judges.contains(check) || *counter == "Uptime");
        assert!(judges, "{source}: {counter}");
    }
}
