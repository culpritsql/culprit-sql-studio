//! The worker of a subscription stops at a row that is there already, and the incident asks who else writes to its tables.
use super::*;
use culprit_core::{Observation, facts::EngineFact};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeActivityIdentity, NativeIdentity, ResetMarker, SharedResourceIdentity,
    SharedResourceKind,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::{ActivityClient, digest},
};
use culprit_portable_roster::engine_ids::POSTGRES;
use culprit_postgres_knowledge::{
    facts::PostgresFact,
    replication_errors::{PostgresReplicationError, PostgresSubscriptionConflict},
    source_question::PostgresAnswer,
    subscription_writers::{SUBSCRIPTION_WRITERS_SOURCE, SharedTables, SubscriptionWriters, WritingSession},
};
use culprit_postgres_portable::capture::{PostgresDataset, PostgresQuestion};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Postgres(PostgresQuestion::SubscriptionWriters);
const ASKED: [&str; 2] = ["2020-01-01T12:05:02Z", "2020-01-01T12:05:03Z"];
const STARTED: &str = "2020-01-01T00:00:00Z";

/// How often the worker of the subscription has failed by that minute, and how often at a key that was there already.
fn errors(minute: u32, failed: u64, existing: u64) -> Frame {
    let source = PostgresReplicationError::Apply.native_source();
    let [observed_from, observed_until] = [0, 1].map(|second| format!("2020-01-01T12:{minute:02}:0{second}Z"));
    let target: CollectionTarget = DatabaseIdentity::server(POSTGRES, "shop", "fixture.invalid", 5432, None).into();
    let total = |name: &str, count| {
        let mut total =
            NativeCounterSample::gauge(name, count, CounterUnit::Count, MeasurementScope::Database, source, name);
        total.nature = CounterNature::Cumulative;
        total.reset = ResetMarker::At("2020-01-01T01:00:00Z".into());
        total
    };
    let set = NativeCounterSet {
        identity: NativeIdentity::new(source)
            .qualified("dbid", "16384")
            .qualified("postmaster_started_at", STARTED)
            .qualified("subid", "42"),
        scope: MeasurementScope::Database,
        properties: [
            ("counter_member", digest(b"member")),
            ("counter_observed_at", observed_from.clone()),
            ("in_recovery", "false".into()),
            ("subname", "orders_sub".into()),
        ]
        .map(|(name, value)| (name.to_owned(), value))
        .into(),
        counters: vec![
            total(PostgresReplicationError::Apply.native_counter(), failed),
            total(PostgresSubscriptionConflict::InsertExists.native_name(), existing),
        ],
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let member = SharedResourceIdentity {
        engine: POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("postgresql"),
        native: NativeIdentity::new("127.0.0.1:5432"),
    };
    let server = NativeReadContext {
        target: target.clone(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(STARTED.into()) },
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: Some(true),
    };
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: 1,
        observed_from,
        observed_until,
        sources: vec![StateSourceCoverage::observed(source.into(), 1, true)],
    };
    Frame {
        source: CollectionDescription {
            target,
            partition: SourcePartition::Target,
            source: "postgres-operational-state".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::snapshot_acquisition(snapshot, server, None),
        },
        records: vec![TelemetryRecord::Operational(Observation::from_counters(source, set).unwrap())],
    }
}

/// Two reads show ten new errors, and each one was such a key.
pub(in crate::collector::fleet::investigations::tests) async fn fixture() -> Harness {
    let [before, after] = [errors(0, 4, 1), errors(5, 14, 11)];
    let mut fixture = Harness::with_activity(quiet_poll_after(&after)).await;
    for read in [before, after] {
        fixture.read_before(read).await;
    }
    that_answers(fixture, QUESTION, "fixture.subscription-writers")
}

/// An import has an open transaction that writes to a table of the subscription.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let SourceReadPrerequisite::Postgres(proof) = &focus.prerequisite else { panic!("a question of PostgreSQL") };
    let import = WritingSession {
        session: NativeActivityIdentity { id: "77".into(), generation: "2020-01-01T11:00:00Z".into() },
        client: ActivityClient {
            application: Some("nightly-import".into()),
            user: Some("batch".into()),
            host: Some("10.2.3.4".into()),
        },
        transaction_began_at: "2020-01-01T12:00:00Z".into(),
        statement: None,
        subscription: None,
        tables: SharedTables { names: vec!["app.orders".into()], count: 1 },
    };
    let writers = SubscriptionWriters {
        subscription: proof.stopped_subscription().unwrap().clone(),
        observed_at: ASKED[0].into(),
        sessions: vec![import],
        subscriptions: vec![],
    };
    let [observed_from, observed_until] = ASKED.map(String::from);
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: Some(true),
    };
    let row = Observation::engine_sample(
        SUBSCRIPTION_WRITERS_SOURCE,
        writers.key().unwrap(),
        EngineFact::Postgres(PostgresFact::SubscriptionWriters(Box::new(writers))),
    );
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: SUBSCRIPTION_WRITERS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::SubscriptionWriters)),
                    records: 1,
                    observed_from,
                    observed_until,
                    sources: vec![StateSourceCoverage::observed(SUBSCRIPTION_WRITERS_SOURCE.into(), 1, true)],
                },
                focus.question,
                focus.key().unwrap(),
                context,
            ),
        },
        records: vec![TelemetryRecord::Operational(row)],
    }
}

#[tokio::test]
async fn the_incident_about_a_stopped_subscription_names_who_else_writes_to_its_table() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await, "the incident has everything that the question needs");
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: asked } = &result.outcome else { panic!("the question has an answer") };
    let asked = asked.capture.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    let analyzed =
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    assert_eq!(analyzed, 1);
    // The errors were counted between two reads, so the incident is over, and with its answer it's only in the history.
    let [revision] = runtime.revisions(&asked).await.try_into().unwrap();
    let state = &revision.episode.source_reads.get(QUESTION).expect("it asked").state;
    let SourceReadStageState::Answered { answer } = state else { panic!("no answer: {state:?}") };
    let SourceReadAnswer::Postgres(PostgresAnswer::SubscriptionWriters(answer)) = answer.as_ref() else {
        panic!("{answer:?}")
    };
    let [_, said] = answer.words().try_into().unwrap();
    let said = said.render();
    let writes =
        "nightly-import, batch@10.2.3.4 (process 77) writes to app.orders of this subscription too, in a transaction";
    assert!(said.starts_with(writes), "{said}");
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "it's asked once");
}
