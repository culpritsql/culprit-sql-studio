use super::*;
use crate::evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseNodeMinute};
use culprit_model::{DatabaseIdentity, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{
    SourcePartition, StateSnapshotDescription,
    own_rows::test_support::{SavedRead, SavedRow},
};

const AT: &str = "2026-01-02T03:04:00Z";

fn last_minute(node: &str) -> ClickhouseFact {
    let row = ClickHouseNodeMinute {
        node: node.into(),
        database: "demo".into(),
        minute: culprit_model::parse_utc_instant(AT).unwrap().timestamp() - 60,
        quota_cpu_fraction: Some(0.5),
        host_cpu_fraction: None,
        resident_bytes: None,
        cgroup_headroom_bytes: None,
        host_available_bytes: None,
        replica_queue: None,
        queued_merges: None,
        cgroup_memory_limit_bytes: None,
    };
    ClickhouseFact::Observation(Box::new(row.into()))
}

/// A read of the system tables on `node` that found this one row.
fn read_of(fact: &ClickhouseFact) -> SavedRead<Infallible> {
    let ClickhouseFact::Observation(point) = fact else { panic!("a row of the system tables") };
    SavedRead {
        target: DatabaseIdentity::server(crate::ID, "demo", "db.example.test", 8443, Some("node".into())).into(),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(point.source_name().into(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

#[test]
fn a_read_of_the_system_tables_holds_only_rows_of_its_own_node_and_tables() {
    let holds = |read: &SavedRead<Infallible>, fact: &ClickhouseFact| {
        let row = RowView { own: Some(fact), row: &() };
        ClickhouseFact::row_fits(read, RowsOf::Dataset(read.snapshot.dataset), row).unwrap()
    };
    let own = last_minute("node");
    assert_eq!(holds(&read_of(&own), &own), RowFits::Yes);
    assert_eq!(holds(&read_of(&own), &last_minute("another node")), RowFits::No);
    type Change = fn(&mut SavedRead<Infallible>);
    let others: [(&str, Change); 3] = [
        ("a read that followed one request", |read| read.bare = false),
        ("a read of the settings", |read| read.snapshot.dataset = DatasetFields::Settings),
        ("a table that this read never asks", |read| read.snapshot.sources[0].source = "system.settings".into()),
    ];
    for (read, change) in others {
        let mut saved = read_of(&own);
        change(&mut saved);
        assert_eq!(holds(&saved, &own), RowFits::No, "{read}");
    }
}

#[test]
fn both_sources_of_the_system_tables_belong_to_clickhouse_alone() {
    let reserves = <ClickhouseFact as OwnRows<SavedRead<Infallible>, SavedRow>>::reserves;
    assert!(reserves(CLICKHOUSE_OPERATIONAL_SOURCE));
    assert!(reserves(CLICKHOUSE_NODE_SOURCE));
    assert!(!reserves("settings"));
}

#[test]
fn a_capture_for_one_request_cannot_be_read_as_the_whole_database() {
    let mut read = read_of(&last_minute("node"));
    assert!(described::<SavedRow>(&read, None).is_ok());
    read.bare = false;
    assert!(described::<SavedRow>(&read, None).is_err());
}
