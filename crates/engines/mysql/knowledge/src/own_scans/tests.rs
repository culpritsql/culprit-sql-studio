use super::*;
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity,
    native_counters::{CounterUnit, NativeCounterSample},
    resources::SequenceCapacity,
};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription, own_rows::test_support::SavedRead,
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
    let source = SavedRead::<MysqlCaptureDataset> {
        target: DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 3306, None).into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        snapshot: StateSnapshotDescription {
            dataset: Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: rows.len() as u32,
            sources: [GLOBAL_STATUS, INNODB_METRICS, WAITS].map(read).into(),
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let identity = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    let capture = SavedCapture {
        identity: &identity,
        source: &source,
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    };
    operational(&capture).unwrap()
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
