use super::*;
use crate::{
    retention::{RetentionCoverage, RetentionSnapshot, RetentionSourceCoverage},
    transaction_metadata::{ActorWitness, PostgresSubtransactionCache, PostgresTransactionMetadata},
};
use culprit_model::{
    ActivityKey, DatabaseIdentity, MeasurementScope, NativeActivityIdentity, NativeIdentity, SharedResourceIdentity,
    SharedResourceKind, SourceContinuity, SourceState, StateSourceCoverage, identity::BlockingRequestState,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, NativeReadContext, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::{
        Answered,
        test_support::{SavedRead, SavedRow},
    },
};

const AT: &str = "2020-01-01T12:00:00Z";

/// A session of the database `shop` that runs a statement.
struct Backend(ActivityKey);

impl TransactionActor for Backend {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        Some(ActorWitness {
            key: &self.0,
            database_oid: Some("42"),
            backend_type: Some("client backend"),
            idle: false,
            statement_available: true,
        })
    }
    fn transaction_database_matches(&self, database: &str) -> bool {
        database == "shop"
    }
}

type Fact = PostgresFact<(), (), Backend, (), (), ()>;

fn shop(host: &str) -> CollectionTarget {
    DatabaseIdentity::server(crate::ID, "shop", host, 5432, None).into()
}

fn read_of(dataset: DatasetFields<PostgresDataset>) -> SavedRead<PostgresDataset> {
    SavedRead {
        target: shop("db.example.test"),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        snapshot: StateSnapshotDescription {
            dataset,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("fixture".into(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

fn holds(read: &SavedRead<PostgresDataset>, rows: RowsOf<'_, Fact>, fact: &Fact) -> RowFits {
    let row = SavedRow {
        source: ObservedSourceId::new("fixture"),
        key: "row".into(),
        scope: MeasurementScope::Database,
        identity: None,
    };
    Fact::row_fits(read, rows, RowView { own: Some(fact), row: &row }).unwrap()
}

fn coverage() -> RetentionCoverage {
    RetentionCoverage { native_sources: vec!["pg_stat_activity".into()], qualified_horizons: vec![] }
}

/// What the server said about the caches of one request, without its shared counters.
fn metadata() -> Fact {
    let request = NativeActivityIdentity { id: "statement".into(), generation: "2020-01-01T11:59:00Z".into() };
    let session = NativeActivityIdentity { id: "7".into(), generation: "2020-01-01T11:00:00Z".into() };
    let focus = ActivityKey { session, request: Some(request), transaction: None };
    Fact::PostgresTransactionMetadata(Box::new(PostgresTransactionMetadata {
        observed_at: AT.into(),
        database_oid: "42".into(),
        database: "shop".into(),
        focus: focus.clone(),
        request_end: BlockingRequestState::SameStatement,
        caches: vec![PostgresSubtransactionCache {
            backend_id: 1,
            actor: Backend(focus),
            transaction_started_at: Some("2020-01-01T11:58:00Z".into()),
            cached_subxids: Some(3),
            overflowed: Some(false),
        }],
        cache_rows: 1,
        cache_limited: false,
        slrus: vec![],
        retention: RetentionSnapshot {
            holders: vec![],
            sources: vec![RetentionSourceCoverage { source: "pg_stat_activity".into(), state: SourceState::Empty }],
            coverage: coverage(),
        },
        retainer_rows: 0,
        retainer_limited: false,
    }))
}

#[test]
fn an_answer_about_transaction_metadata_comes_from_the_asked_server_and_says_how_much_it_saw() {
    let read = read_of(DatasetFields::Native(PostgresDataset::TransactionMetadata));
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new("member"),
    };
    let asked = |host: &str| NativeReadContext {
        target: shop(host),
        partition: SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some("start".into()) },
        observed_from: AT.into(),
        observed_until: AT.into(),
        database_writable: Some(true),
    };
    let fits = |host: &str, single: Option<SourceState>| {
        let answer = Answered { execution: &asked(host), single };
        holds(&read, RowsOf::Question(PostgresQuestion::TransactionMetadata, answer), &metadata())
    };
    assert_eq!(fits("db.example.test", Some(SourceState::Partial)), RowFits::Yes);
    assert_eq!(fits("standby.example.test", Some(SourceState::Partial)), RowFits::No, "another server");
    assert_eq!(fits("db.example.test", Some(SourceState::Collected)), RowFits::No, "it has no counters");
    assert_eq!(fits("db.example.test", None), RowFits::No, "the read declared more than one row");
}

#[test]
fn an_answer_about_a_subscription_comes_from_the_asked_database_while_it_was_read() {
    use crate::{subscription_writers::tests::read_with, transaction_metadata::test_support::context};
    let mut read = read_of(DatasetFields::Native(PostgresDataset::SubscriptionWriters));
    let now = context(crate::fixtures::scripted::AT);
    read.target = now.target.clone();
    let writers = Fact::SubscriptionWriters(Box::new(read_with(&[]).0));
    let fits = |execution: &NativeReadContext, single: Option<SourceState>| {
        let answer = Answered { execution, single };
        holds(&read, RowsOf::Question(PostgresQuestion::SubscriptionWriters, answer), &writers)
    };
    let one = Some(SourceState::Collected);
    assert_eq!(fits(&now, one), RowFits::Yes);
    assert_eq!(fits(&now, None), RowFits::No, "the read declared more than one row");
    let elsewhere = NativeReadContext { target: shop("standby.example.test"), ..now };
    assert_eq!(fits(&elsewhere, one), RowFits::No);
    assert_eq!(fits(&context("2026-11-15T10:00:01Z"), one), RowFits::No, "a read at another time");
}

#[test]
fn only_the_read_about_cleanup_says_who_holds_it_up() {
    let holds = |dataset, fact: &Fact| holds(&read_of(dataset), RowsOf::Dataset(dataset), fact);
    let seen = Fact::RetentionCoverage(Box::new(coverage()));
    assert_eq!(holds(DatasetFields::Cleanup, &seen), RowFits::Yes);
    assert_eq!(holds(DatasetFields::Operational, &seen), RowFits::No);
    assert_eq!(holds(DatasetFields::Cleanup, &metadata()), RowFits::No);
}

/// Only the lists of PostgreSQL's own and the read about cleanup have rows that no other engine has. The rule holds for
/// each page that the table can get.
#[test]
fn a_capture_holds_the_rows_of_the_read_that_fills_it() {
    use DatasetFields::{Cleanup, Jobs, Operational, Tables};
    let (here, partition) = (shop("db.example.test"), SourcePartition::Target);
    for (read, dataset, fits) in [
        (Some(Read::Page(PageRead::Operational)), Operational, true),
        (Some(Read::Page(PageRead::Operational)), Tables, false),
        (Some(Read::Page(PageRead::Tables)), Tables, true),
        (Some(Read::Page(PageRead::Cleanup)), Cleanup, true),
        (Some(Read::Page(PageRead::Cleanup)), Tables, false),
        (Some(Read::Jobs), Jobs, false),
        (None, Tables, false),
    ] {
        assert_eq!(is_brought_by(read, &here, &partition, &dataset), fits, "{read:?} in a capture of {dataset:?}");
    }
}
