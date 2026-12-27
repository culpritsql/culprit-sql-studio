mod pressure;

use super::*;
use crate::replication_errors::PostgresReplicationError;
use culprit_model::{
    CaptureIdentity, CaptureRevision, DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity,
    SourceState,
    catalog::Setting,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::SequenceCapacity,
};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription, own_rows::test_support::SavedRead,
};
use std::collections::BTreeSet;

const AT: &str = "2026-01-02T03:04:00Z";

/// One set of counters and the source that supplied it.
struct CounterRow(ObservedSourceId, NativeCounterSet);

impl SavedRow for CounterRow {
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

fn database(name: &str, age: u64) -> CounterRow {
    let scope = MeasurementScope::Database;
    let set = NativeCounterSet {
        identity: NativeIdentity::new(name),
        scope,
        counters: vec![NativeCounterSample::gauge(
            MULTIXACT_AGE,
            age,
            CounterUnit::Count,
            scope,
            DATABASE_AGE,
            MULTIXACT_AGE,
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: [(crate::connection_outcomes::DATABASE.into(), name.into())].into(),
    };
    CounterRow(ObservedSourceId::new(DATABASE_AGE), set)
}

/// The scan's part of a capture with these rows. It read another view first and then `pg_database`.
fn scan(rows: &[CounterRow]) -> Result<ScanParts<FreezeAge, PostgresParts>> {
    let ages = StateSourceCoverage::collected(DATABASE_AGE.into(), rows.len() as u32);
    let limit = Setting {
        name: MULTIXACT_FREEZE_MAX_AGE.into(),
        value: "400000000".into(),
        default_value: None,
        scope: "server".into(),
    };
    saved(shop(), rows, vec![StateSourceCoverage::not_applicable(IO_SOURCE.into()), ages], &[limit])
}

fn shop() -> culprit_protocol::CollectionTarget {
    DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 5432, None).into()
}

fn saved(
    target: culprit_protocol::CollectionTarget,
    rows: &[CounterRow],
    sources: Vec<StateSourceCoverage>,
    settings: &[Setting],
) -> Result<ScanParts<FreezeAge, PostgresParts>> {
    let source = SavedRead::<PostgresDataset> {
        target,
        partition: SourcePartition::Target,
        source: "fixture".into(),
        snapshot: StateSnapshotDescription {
            dataset: Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: rows.len() as u32,
            sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let identity = CaptureIdentity {
        observation_id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
        revision: Some(CaptureRevision { outbox_id: "fixture".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let capture = SavedCapture {
        identity: &identity,
        source: &source,
        scope: None,
        settings,
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    };
    match source.target {
        culprit_protocol::CollectionTarget::Database(_) => operational(&capture, |age| age),
        culprit_protocol::CollectionTarget::Shared(_) => instance(&capture),
        _ => unreachable!("the fixture only builds database and shared captures"),
    }
}

fn states(parts: &ScanParts<FreezeAge, PostgresParts>) -> Vec<(&str, SourceState)> {
    let ScanSources::Explained(sources) = &parts.sources else { panic!("PostgreSQL explains these reads") };
    sources.iter().map(|read| (read.source.as_str(), read.state)).collect()
}

#[test]
fn a_saved_capture_says_how_old_the_multixacts_of_its_one_database_are() {
    let parts = scan(&[database("shop", 150_000_000)]).unwrap();
    assert_eq!(states(&parts), [(MULTIXACTS.name, SourceState::Collected)]);
    let age = FreezeAge { subject: "shop".into(), age: 150_000_000.0, freeze_max_age: Some(400_000_000.0) };
    let observed = ObservedFact { source: MULTIXACTS.name, scope: MeasurementScope::Database, fact: age };
    assert_eq!(parts.observed, [observed]);

    let empty = scan(&[]).unwrap();
    assert_eq!(states(&empty), [(MULTIXACTS.name, SourceState::Empty)]);
    assert!(empty.observed.is_empty());
}

#[test]
fn a_saved_capture_with_the_ages_of_two_databases_is_refused() {
    assert!(scan(&[database("shop", 1), database("billing", 2)]).is_err());
}

#[test]
fn the_error_counters_without_a_finding_are_the_ones_that_open_an_incident() {
    let left: BTreeSet<_> = DECIDED.iter().filter(|(_, used)| *used == ERRORS).map(|(source, _)| *source).collect();
    let mut opens: BTreeSet<_> =
        PostgresReplicationError::counters().map(PostgresReplicationError::native_source).collect();
    opens.insert(ARCHIVER_SOURCE);
    assert_eq!(left, opens);
}

#[test]
fn plans_need_a_live_scan_but_their_statement_and_index_counters_can_be_retained() {
    assert_eq!(PostgresAcquisition::live_requirement(Capability::QueryPlans), Some(OnlyLive::NoSavedPlans));
    for captured in [Capability::StatementStats, Capability::TableStats, Capability::IndexUsage] {
        assert_eq!(PostgresAcquisition::live_requirement(captured), None);
    }
}
