//! Small scans for the checks that report nothing in any demo: what makes them report, and little else.
//!
//! Each problem rests on one reading, so losing that reading leaves nothing else to see it by.

use std::sync::LazyLock;

use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    Environment, MeasurementScope, Profile, SignalScope, SourceState,
    coverage::SourceOutcome,
    resources::{CleanupHolder, OpenTransaction, SequenceCapacity, Signal, SignalUnit, TransactionActivity},
};

use crate::{Observation, Snapshot, SnapshotDraft, SnapshotNative};

mod clickhouse;
mod mssql;
mod mysql;
mod postgres;
mod sqlite;
mod yugabyte;

/// What a read finds in its own example, by the name of its source.
type CheckedRead = (&'static str, Vec<Observation>);

/// The reads whose rows a check looks at as they are. So the check of a new one needs no scan here.
static CHECKED_READS: LazyLock<[(&str, &Profile, Vec<CheckedRead>); 2]> = LazyLock::new(|| {
    [
        ("mssql-checked-reads", &culprit_mssql_portable::PROFILE, mssql::checked_reads()),
        ("sqlite-checked-reads", &culprit_sqlite_portable::PROFILE, sqlite::checked_reads()),
    ]
});

/// Such rows are observations of the scan and nothing else.
pub(super) fn is_checked_read(source: &str) -> bool {
    CHECKED_READS.iter().any(|(_, _, reads)| reads.iter().any(|(name, _)| *name == source))
}

fn with_checked_reads() -> impl Iterator<Item = (&'static str, SnapshotDraft)> {
    CHECKED_READS.iter().map(|(name, profile, reads)| {
        let sources: Vec<_> = reads.iter().map(|(source, _)| *source).collect();
        // Nothing but these rows, and not each engine says when it started.
        let bare = fixture(profile).with(|fields| (fields.server.started_at, fields.pressure) = (None, None));
        let mut scan = draft(bare, &sources);
        scan.observations.extend(reads.iter().flat_map(|(_, rows)| rows.clone()));
        (*name, scan)
    })
}

/// Each scan by its name.
pub(super) fn all() -> Vec<(&'static str, SnapshotDraft)> {
    let mut scans = vec![
        ("mssql-unattended", mssql::unattended()),
        ("mssql-query-store", mssql::recorded_statements()),
        ("mssql-one-statement", mssql::one_statement()),
        ("mssql-pressed", mssql::pressed()),
        ("postgres-managed", postgres::managed()),
        ("postgres-aging", postgres::aging()),
        ("postgres-tables", postgres::with_costly_tables()),
        ("postgres-statements", postgres::with_costly_statements()),
        ("postgres-held-up", postgres::held_up()),
        ("postgres-busy", postgres::busy(true)),
        ("postgres-quiet", postgres::busy(false)),
        ("mysql-waiting", mysql::waiting(true)),
        ("mysql-quiet", mysql::waiting(false)),
        ("mysql-guessing-replica", mysql::replica_that_guesses()),
        ("mariadb-node-out-of-cluster", mysql::galera_node(false, 0.0)),
        ("mariadb-flow-control", mysql::galera_node(true, 0.5)),
        ("yugabyte-retries", yugabyte::retrying()),
        ("sqlite-full-disk", sqlite::on_a_full_disk()),
        ("sqlite-request-log", sqlite::with_repeated_requests()),
        ("clickhouse-full-disk", clickhouse::on_a_full_disk()),
        ("clickhouse-crowded-partition", clickhouse::with_a_crowded_partition()),
        ("clickhouse-slow-client", clickhouse::with_a_slow_client()),
    ];
    scans.extend(with_checked_reads());
    scans
}

fn fixture(profile: &'static Profile) -> ScanFixture {
    ScanFixture::shipped(profile).with(|fields| fields.environment = Environment::Production)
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

/// What the whole server counted since the fixture's window began.
fn of_the_server(key: &str, value: f64, unit: SignalUnit) -> Signal {
    let counted = Signal::new(key, key, value, unit, SignalScope::SinceStartup).counted_for(Some(240.0));
    Signal { measurement_scope: Some(MeasurementScope::Server), ..counted }
}

/// How much of the connection limit is in use now.
fn connections(percent: f64) -> Signal {
    let key = culprit_model::resources::signal_id::CONNECTIONS;
    let now = Signal::new(key, key, percent, SignalUnit::Percent, SignalScope::Now);
    Signal { measurement_scope: Some(MeasurementScope::Server), ..now }
}

/// An application changed rows an hour ago, and its session does nothing since then.
fn forgotten_transaction() -> OpenTransaction {
    OpenTransaction {
        session: "71".into(),
        seconds: 3_600.0,
        program: Some("order-api".into()),
        activity: TransactionActivity::IdleInTransaction,
        holder: CleanupHolder::Session,
        wrote: Some(true),
        ..Default::default()
    }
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
