//! The question who else writes to the tables of a stopped subscription, and what the server answers.
use super::*;
use crate::postgres::fixtures::{BACKEND, row};
use culprit_core::{Observation, read_adapter::FrozenObservation};
use culprit_model::{
    CaptureIdentity, CaptureRevision, DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker,
    SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::SourceContinuity,
};
use culprit_portable_roster::engine_ids::POSTGRES;
use culprit_postgres_knowledge::{
    replication_errors::PostgresSubscriptionConflict,
    source_question::PostgresPrerequisite,
    subscription_writers::{
        SUBSCRIPTION_WRITERS_SOURCE, StoppedSubscription, SubscriptionWriters, SubscriptionWritersRead,
    },
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};

const SOURCE: &str = "pg_stat_subscription_stats";
const OPENED: [&str; 2] = ["2026-11-15T10:05:00Z", "2026-11-15T10:05:01Z"];
const ASKED: [&str; 2] = ["2026-11-15T10:05:02Z", "2026-11-15T10:05:03Z"];
const STARTED: &str = "2026-11-14T00:00:00Z";

fn server(started: &str, at: [&str; 2]) -> NativeReadContext {
    let [observed_from, observed_until] = at.map(String::from);
    let member = SharedResourceIdentity {
        engine: POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("postgresql"),
        native: NativeIdentity::new("127.0.0.1:5432"),
    };
    NativeReadContext {
        target: DatabaseIdentity::server(POSTGRES, "shop", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(started.into()) },
        observed_from,
        observed_until,
        database_writable: Some(true),
    }
}

fn counted(subscription: &str) -> TelemetryRecord {
    let scope = MeasurementScope::Database;
    let mut total =
        NativeCounterSample::gauge("apply_error_count", 7, CounterUnit::Count, scope, SOURCE, "apply_error_count");
    total.nature = CounterNature::Cumulative;
    total.reset = ResetMarker::At(STARTED.into());
    let set = NativeCounterSet {
        identity: NativeIdentity::new(SOURCE)
            .qualified("dbid", "16384")
            .qualified("postmaster_started_at", STARTED)
            .qualified("subid", subscription),
        scope,
        properties: Default::default(),
        counters: vec![total],
        ratios: vec![],
        ratio_gaps: vec![],
    };
    TelemetryRecord::Operational(Observation::from_counters(SOURCE, set).unwrap())
}

pub(crate) fn question() -> CollectionRequest {
    let subscription = StoppedSubscription {
        id: "42".into(),
        name: "orders_sub".into(),
        conflicts: vec![PostgresSubscriptionConflict::InsertExists],
        counted_at: OPENED[0].into(),
    };
    question_about(subscription, server(STARTED, OPENED))
}

/// This server showed the conflicts that it had counted for this subscription.
pub(crate) fn question_about(subscription: StoppedSubscription, context: NativeReadContext) -> CollectionRequest {
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: "postgres-operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::snapshot_acquisition(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
            },
            context.clone(),
            None,
        ),
    };
    let capture = CaptureIdentity {
        observation_id: "stopped-subscription".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"stopped subscription outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&context.target.engine()).unwrap();
    let exported = ExportedRecord::new_in(&source, &capture, counted(&subscription.id), engine).unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&source, &digest(b"stopped subscription"), &exported, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question: SUBSCRIPTION_WRITERS,
        prerequisite: SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedStoppedSubscription {
            subscription: Box::new(subscription),
        }),
    };
    let execution = SourceReadExecutionScope::from_context(SUBSCRIPTION_WRITERS, &context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::default(),
    }
}

/// An import has an open transaction that writes to a table of the subscription.
fn answered(started: &str) -> SubscriptionWritersRead {
    let rows = [
        row(&[("kind", Some("asked")), ("subscription", Some("orders_sub")), ("observed", Some(ASKED[0]))]),
        row(&[
            ("kind", Some("session")),
            ("pid", Some("77")),
            ("tables", Some("1")),
            ("names", Some(r#"["app.orders"]"#)),
            ("login", Some("batch")),
            ("application", Some("nightly-import")),
            ("host", Some("10.2.3.4")),
            ("started", Some(BACKEND)),
            ("began", Some(BACKEND)),
            ("statement", None),
            ("statement_bytes", None),
            ("statement_cut", None),
        ]),
    ];
    let asked = selected(&question()).unwrap().subscription;
    let grammar = culprit_postgres_portable::PROFILE.grammar();
    let (writers, coverage) = SubscriptionWriters::decode(asked, &rows, grammar).unwrap();
    SubscriptionWritersRead { context: server(started, ASKED), writers, coverage }
}

#[test]
fn the_read_gets_the_subscription_from_the_incident() {
    let asked = selected(&question()).unwrap();
    assert_eq!((asked.subscription.id.as_str(), asked.subscription.name.as_str()), ("42", "orders_sub"));
    // Without its question, nobody knows which subscription.
    let plain = CollectionRequest { selection: CollectionSelection::plain_activity(), ..question() };
    assert_eq!(selected(&plain).err().unwrap().code, invalid().code);
}

#[test]
fn the_answer_is_one_row_from_the_server_that_counted_the_errors() {
    let request = question();
    let bind = |read| bind_postgres_subscription_writers(read, &request);
    let FrozenObservation { description, records } = bind(answered(STARTED)).unwrap();
    description.matches_request(&request).unwrap();
    assert!(description.observation.covers_request());
    assert_eq!(description.source, SUBSCRIPTION_WRITERS_SOURCE);
    let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one row, not {records:?}") };
    assert_eq!(row.source, SUBSCRIPTION_WRITERS_SOURCE);
    assert!(bind(answered("2026-11-15T10:05:01Z")).is_err(), "after a restart, nobody of that time is left");
}
