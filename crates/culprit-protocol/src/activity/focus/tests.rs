use super::*;
use crate::{
    activity::{ActivityBlockingStatus, ActivityCounters, RunKey, RunningRequest},
    batch_id,
    custody::{EvidenceOrigin, REPRESENTATION_VERSION},
};
use culprit_model::{
    ActivityKey, Counter, DatabaseIdentity, NativeActivityIdentity,
    identity::{CaptureIdentity, SessionLifecycle},
    plan::PayloadUnavailable,
};
use std::convert::Infallible;

/// What the server calls the plan.
struct Plan(Option<&'static str>);

impl NativeSessionDetails for Plan {
    fn fits_engine(&self, _: &EngineId) -> bool {
        true
    }
    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        true
    }
    fn open_transaction(&self) -> Option<&str> {
        None
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        None
    }
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn query_memory(&self) -> Option<&[crate::activity::QueryMemory]> {
        None
    }

    fn transaction_log(&self) -> Option<crate::activity::TransactionLog> {
        None
    }
    fn plan_id(&self) -> Option<&str> {
        self.0
    }
    fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
        vec![]
    }
    fn works_for(
        &self,
    ) -> Option<(culprit_model::derived_diagnosis::DerivedPartKind, crate::derived_diagnosis::responsibility::PartName)>
    {
        None
    }
    fn hide_for_sharing(&mut self) {}
}

type Request = ActivityRequestFocus<RequestPoint<Plan, Infallible>>;

/// A request that a poll saw at 10:00:00 and that had run for so long by then.
fn request(database: &str, query: Option<&str>, plan: Option<&'static str>, ran_ms: Option<u64>) -> Request {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    let key = ActivityKey { session: named("42"), request: Some(named("0")), transaction: None };
    let engine = EngineId::from_static("fixture");
    Request {
        parent: DiagnosticEvidenceRef {
            origin: EvidenceOrigin::Capture,
            batch_id: batch_id("poll", TelemetryStream::ActivityObservations).unwrap(),
            capture: CaptureIdentity { observation_id: "poll".into(), revision: None },
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(key.clone()),
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        },
        target: CollectionTarget::Database(DatabaseIdentity::server(engine, database, "db.example.test", 1000, None)),
        partition: SourcePartition::Target,
        database_writable: Some(true),
        source: "activity".into(),
        epoch: "started".into(),
        original_observed_at: "2026-11-13T10:00:00Z".into(),
        original: RequestPoint {
            session_context: Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(Plan(plan))),
            })),
            blocking_status: ActivityBlockingStatus::Known,
            waiting_on_lock: None,
            key,
            idle: false,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "running".into(),
            database: Some(database.into()),
            command: None,
            last_request_age_ms: None,
            open_transactions: None,
            elapsed_ms: ran_ms.map(Counter::new),
            transaction_age_ms: None,
            session_counters: ActivityCounters::default(),
            request_counters: None,
            wait: None,
            query_hash: query.map(str::to_owned),
            statement_identity: None,
            code: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: None,
            statement_maintenance: None,
        },
        statement_identity: None,
    }
}

const READ_AT: &str = "2026-11-13T09:59:30Z";

#[test]
fn requests_do_the_same_only_with_the_same_statement_and_plan_in_the_same_database() {
    let same = |database, query, plan| request(database, query, plan, Some(60_000));
    let asked = same("orders", Some("query"), Some("plan"));
    for (other, the_same) in [
        (same("orders", Some("query"), Some("plan")), true),
        (same("orders", Some("query"), Some("another plan")), false),
        (same("orders", Some("another query"), Some("plan")), false),
        // The same text can have other tables there.
        (same("archive", Some("query"), Some("plan")), false),
        (same("orders", Some("query"), None), false),
        (same("orders", None, Some("plan")), false),
    ] {
        let work = (&other.original.database, &other.original.query_hash);
        assert_eq!(other.did_the_same(&asked, READ_AT), the_same, "{work:?}");
    }
}

/// Two requests that both name no plan aren't the same because of that, and neither is a request with itself.
#[test]
fn an_unknown_plan_is_never_the_same_one() {
    let unknown = request("orders", Some("query"), None, Some(60_000));
    assert!(!unknown.did_the_same(&unknown, READ_AT));
}

/// The poll saw it at 10:00:00, half a minute after the read.
#[test]
fn a_request_that_began_after_the_read_was_not_seen_by_it() {
    let asked = request("orders", Some("query"), Some("plan"), Some(90_000));
    for (ran_ms, seen) in [(Some(60_000), true), (Some(30_000), true), (Some(29_999), false), (None, false)] {
        let other = request("orders", Some("query"), Some("plan"), ran_ms);
        assert_eq!(other.did_the_same(&asked, READ_AT), seen, "it ran for {ran_ms:?} ms");
    }
    assert!(!asked.did_the_same(&asked, "no time"));
}

#[test]
fn a_native_wait_belongs_to_named_work_on_the_request_database_and_instance_only() {
    use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
    let mut focus = request("orders", Some("hash"), None, Some(50));
    let instance = SharedResourceIdentity {
        engine: focus.target.engine(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("first"),
    };
    focus.partition = SourcePartition::InstanceLocal { member: Some(instance), epoch: Some(focus.epoch.clone()) };
    focus.original.wait = Some(crate::activity::ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("IO".into()),
        elapsed_ms: Some(Counter::new(25)),
        owners: vec![],
        resources: None,
    });
    // The query hash alone does not name this execution.
    assert_eq!(focus.named_local_wait_type(), None);
    focus.original.statement_identity = Some(NativeIdentity::new("read orders"));
    assert_eq!(focus.named_local_wait_type(), Some("IO"));
    focus.original.scope = ActivityScopeBasis::SessionDatabase;
    assert_eq!(focus.named_local_wait_type(), None);
    focus.original.scope = ActivityScopeBasis::RequestDatabase;
    focus.partition = SourcePartition::Target;
    assert_eq!(focus.named_local_wait_type(), None);
}
