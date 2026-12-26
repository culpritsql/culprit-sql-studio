//! Small scans for the checks that report nothing in any demo: what makes them report, and little else.
//!
//! Each problem rests on one reading, so losing that reading leaves nothing else to see it by.

use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{Environment, Profile, SourceState, coverage::SourceOutcome, resources::SequenceCapacity};

use crate::{Snapshot, SnapshotDraft, SnapshotNative};

mod clickhouse;
mod mssql;
mod mysql;
mod postgres;
mod sqlite;
mod yugabyte;

/// Each scan by its name.
pub(super) fn all() -> Vec<(&'static str, SnapshotDraft)> {
    vec![
        ("mssql-unattended", mssql::unattended()),
        ("mssql-query-store", mssql::recorded_statements()),
        ("postgres-managed", postgres::managed()),
        ("postgres-aging", postgres::aging()),
        ("mariadb-node-out-of-cluster", mysql::galera_node(false, 0.0)),
        ("mariadb-flow-control", mysql::galera_node(true, 0.5)),
        ("yugabyte-retries", yugabyte::retrying()),
        ("sqlite-full-disk", sqlite::on_a_full_disk()),
        ("clickhouse-full-disk", clickhouse::on_a_full_disk()),
    ]
}

fn fixture(profile: &'static Profile) -> ScanFixture {
    ScanFixture::of(profile).with(|fields| fields.environment = Environment::Production)
}

fn draft(fixture: ScanFixture, read: &[&str]) -> SnapshotDraft {
    let base = fixture.admit().base().clone();
    let native = SnapshotNative::empty(base.fields().server.engine.clone());
    let mut scan = Snapshot::from_parts(base, native).unwrap().into_draft().unwrap();
    scan.sources.extend(read.iter().map(|source| SourceOutcome {
        source: culprit_model::SourceId::parse(source).unwrap(),
        state: SourceState::Collected,
        reason: None,
    }));
    scan
}

/// An `integer` sequence that has given out `current`.
fn sequence(name: &str, current: u32) -> SequenceCapacity {
    SequenceCapacity {
        name: format!("app.{name}"),
        table: None,
        current: current.to_string(),
        increment: "1".into(),
        minimum: "1".into(),
        maximum: i32::MAX.to_string(),
        cycles: false,
        allocated: true,
    }
}
