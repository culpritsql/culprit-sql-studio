//! The original counters and their reset must survive the normal producer and signed row identity.

use culprit_postgres_knowledge::{
    replication_errors::{PostgresReplicationError, PostgresSubscriptionConflict},
    source_question::PostgresPrerequisite,
    subscription_writers::{StoppedSubscription, SubscriptionWriters},
};

use super::owned_fixture::{Captured, capture_parent, specification};
use super::*;
use crate::postgres::captures::SUBSCRIPTION_WRITERS;
use culprit_core::{ObservationBody, facts::EngineFact};
use culprit_model::native_counters::NativeCounterSet;
use culprit_pgwire_host::connect::Connector;
use culprit_postgres_provider::native_test_support::actor::Actor;
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, connection::ConnectionSpec};

const IMPORT: &str = "culprit-nightly-import";

#[tokio::test]
#[ignore = "requires dev/smoke-providers.py postgres-subscription-errors"]
async fn native_subscription_error_intervals() {
    let budget = CollectionBudget::default();
    let connection = specification("culprit_smoke", budget.clone()).await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let mut captured = capture_parent(&connection, request.clone(), &CancellationToken::new()).await;
    let set = subscription(&captured, "orders_sub");
    assert!(set.identity.qualifiers.contains_key("subid"));
    assert!(set.properties.contains_key("counter_observed_at"));
    assert!(set.properties.contains_key("counter_member"));
    assert_eq!(set.properties["in_recovery"], "false");
    let count = |name| native_count(set, name);
    assert!(count("apply_error_count") >= 1);
    assert_eq!(count("confl_insert_exists"), count("apply_error_count"));
    assert_eq!(count("sync_error_count"), 0);
    let before_errors = count("apply_error_count");
    let before = captured.original_evidence();
    let mut import = actor(&connector(&connection), IMPORT).await;
    import.execute("BEGIN").await.unwrap();
    import.execute("INSERT INTO replicated_orders VALUES (100)").await.unwrap();
    retry_failure(&connection, FixtureFailure::Apply, before_errors).await;
    let later = captured.followup(&connection, request.clone(), &CancellationToken::new()).await;
    let after = later.original_evidence();
    let intervals = error_intervals(&before, &after);
    let [interval] = intervals.as_slice() else { panic!("expected the repeated native apply failure") };
    assert_eq!(interval.error, PostgresReplicationError::Apply);
    assert_eq!(interval.subject, "orders_sub");
    let total = subscription(&later, "orders_sub")
        .counters
        .iter()
        .find(|c| c.key == "apply_error_count")
        .unwrap()
        .value
        .integer()
        .unwrap();
    assert_eq!(interval.increase(), Some(total - before_errors));
    assert_eq!(
        interval.subscription_conflict_changes().collect::<Vec<_>>(),
        [(PostgresSubscriptionConflict::InsertExists, total - before_errors)]
    );
    assert_eq!(
        (&interval.before.reference.capture, &interval.after.reference.capture),
        (&captured.manifest.capture, &later.manifest.capture)
    );
    let writers = who_else_writes(&mut captured, &later, interval, &connection).await;
    let [writer] = writers.sessions.as_slice() else { panic!("one transaction is open there: {writers:?}") };
    assert_eq!(writer.session.id, import.identity.id);
    assert_eq!(writer.client.application.as_deref(), Some(IMPORT));
    assert!(writer.client.user.is_some(), "{writer:?}");
    assert_eq!(writer.tables.names, ["public.replicated_orders"]);
    let statement = writer.statement.as_ref().and_then(|statement| statement.shown_text()).unwrap();
    assert!(statement.contains("INSERT INTO replicated_orders"), "{statement}");
    assert!(writers.subscriptions.is_empty(), "the other subscription has a table of its own: {writers:?}");
    // The initial copy needs a slot, and the server waits with that for every open transaction.
    assert!(import.retire().await);
    let baseline = native_count(subscription(&later, "copy_sub"), "sync_error_count");
    retry_failure(&connection, FixtureFailure::InitialCopy, baseline).await;
    let copied = captured.followup(&connection, request.clone(), &CancellationToken::new()).await;
    let copy_evidence = copied.original_evidence();
    let changes = error_intervals(&after, &copy_evidence);
    let [copy] = changes.as_slice() else { panic!("expected one initial-copy failure interval") };
    assert_eq!(copy.error, PostgresReplicationError::InitialSync);
    assert_eq!(copy.subject, "copy_sub");
    assert_eq!(copy.increase(), Some(native_count(subscription(&copied, "copy_sub"), "sync_error_count") - baseline));
    assert_eq!(native_count(subscription(&copied, "copy_sub"), "apply_error_count"), 0);
    assert!(copy.conflict_details().is_empty());

    let restricted = ConnectionSpec {
        user: Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap()),
        password: Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap().into()),
        ..connection
    };
    let restricted_capture = captured.followup(&restricted, request, &CancellationToken::new()).await;
    let restricted_set = subscription(&restricted_capture, "orders_sub");
    assert_eq!(restricted_set.counters, subscription(&later, "orders_sub").counters);
    assert!(!restricted_set.properties.contains_key("counter_member"));
    assert!(error_intervals(&after, &restricted_capture.original_evidence()).is_empty());
}

/// The question about a subscription that `shown` found stopped.
pub(super) fn about(stopped: StoppedSubscription, basis: DiagnosticEvidenceRef, shown: &Captured) -> CollectionRequest {
    let context = shown.source().source_read_context().unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question: SUBSCRIPTION_WRITERS,
        prerequisite: SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedStoppedSubscription {
            subscription: Box::new(stopped),
        }),
    };
    let execution = SourceReadExecutionScope::from_context(SUBSCRIPTION_WRITERS, &context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::default(),
    }
}

/// The question of the incident, from the errors that the server counted to its answer.
async fn who_else_writes(
    captured: &mut Captured,
    later: &Captured,
    interval: &PostgresErrorInterval,
    connection: &ConnectionSpec,
) -> SubscriptionWriters {
    let id = &subscription(later, &interval.subject).identity.qualifiers["subid"];
    let stopped = StoppedSubscription::of(interval, id).expect("a row was in its way");
    let request = about(stopped, interval.after.reference.clone(), later);
    let answer = captured.followup(connection, request, &CancellationToken::new()).await;
    let [row] = answer.records.as_slice() else { panic!("one row, not {}", answer.records.len()) };
    let TelemetryRecord::Operational(row) = &row.record else { panic!("{row:?}") };
    let ObservationBody::Engine(EngineFact::Postgres(fact)) = &row.body else { panic!("{row:?}") };
    fact.subscription_writers().expect("the answer").clone()
}

fn connector(spec: &ConnectionSpec) -> Connector {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    culprit_postgres_provider::native_test_support::inspection::connector(spec, owner).unwrap()
}

/// A session that may change something.
async fn actor(connector: &Connector, application: &str) -> Actor {
    let marker = format!("culprit_owned_{}", culprit_postgres_provider::native_test_support::owner());
    Actor::open(connector, "culprit_smoke", &marker, application, &CancellationToken::new()).await.unwrap()
}

fn subscription<'a>(captured: &'a Captured, name: &str) -> &'a NativeCounterSet {
    captured
        .records
        .iter()
        .find_map(|row| {
            let TelemetryRecord::Operational(point) = &row.record else { return None };
            let culprit_core::ObservationBody::CounterSet(set) = &point.body else { return None };
            (point.source == "pg_stat_subscription_stats"
                && set.properties.get("subname").map(String::as_str) == Some(name))
            .then_some(set)
        })
        .unwrap()
}

// The fixture owns both the publication and this disabled subscription. Replaying its pending insert
// makes PostgreSQL produce another real failure between independently sealed collector reads.
fn native_count(set: &NativeCounterSet, name: &str) -> u64 {
    let counter = set.counters.iter().find(|counter| counter.key == name).unwrap();
    // The server has no time of a reset until somebody resets the statistics, and the fixture does that for one of the two.
    let was_reset = matches!(counter.reset, culprit_model::time::ResetMarker::At(_));
    assert_eq!(was_reset, set.properties["subname"] == "copy_sub", "{counter:?}");
    counter.value.integer().unwrap()
}

#[derive(Clone, Copy)]
enum FixtureFailure {
    Apply,
    InitialCopy,
}

impl FixtureFailure {
    fn subscription(self) -> &'static str {
        match self {
            Self::Apply => "orders_sub",
            Self::InitialCopy => "copy_sub",
        }
    }

    fn counter(self) -> &'static str {
        match self {
            Self::Apply => "apply_error_count",
            // From 19 on, tables have a counter of their own.
            Self::InitialCopy => {
                "coalesce(to_jsonb(s)->'sync_table_error_count',to_jsonb(s)->'sync_error_count')::bigint"
            }
        }
    }
}

async fn retry_failure(spec: &ConnectionSpec, failure: FixtureFailure, baseline: u64) {
    let connector = connector(spec);
    let client = connector.connect_unsettled_for_test(culprit_pgwire_host::connect::INTERACTIVE).await.unwrap();
    let mut subscriber_control = actor(&connector, "culprit-subscription-fixture").await;
    subscriber_control.execute(&format!("ALTER SUBSCRIPTION {} ENABLE", failure.subscription())).await.unwrap();
    let outcome =
        tokio::time::timeout(std::time::Duration::from_secs(30), wait_for_error(&client, failure, baseline)).await;
    let disabled = subscriber_control.execute(&format!("ALTER SUBSCRIPTION {} DISABLE", failure.subscription())).await;
    assert!(subscriber_control.retire().await);
    disabled.unwrap();
    outcome.expect("the subscriber reported the native error before the fixture deadline").unwrap();
}

async fn wait_for_error(
    client: &tokio_postgres::Client,
    failure: FixtureFailure,
    baseline: u64,
) -> std::result::Result<(), tokio_postgres::Error> {
    let baseline = i64::try_from(baseline).unwrap();
    let query = format!(
        "/* culprit */ SELECT {} FROM pg_catalog.pg_stat_subscription_stats s WHERE s.subname=$1",
        failure.counter()
    );
    loop {
        let row = client.query_one(&query, &[&failure.subscription()]).await?;
        if row.get::<_, i64>(0) > baseline {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
