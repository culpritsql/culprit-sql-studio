//! The host projects validated native assignments into the collector’s portable health contracts.

use culprit_core::telemetry::*;
use culprit_native_collector::collector::health::CollectorHealth;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, FleetCollectionEvent, FleetWork,
    MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason, OutboxLimits,
};

fn empty_outbox() -> OutboxStatus {
    OutboxStatus {
        outbox_id: "fixture".into(),
        limits: OutboxLimits::default(),
        captures: 0,
        quarantine_rules: Default::default(),
        ready: 0,
        unarchived: 0,
        oldest_unarchived_ms: None,
        source_debts: 0,
        unconfirmed_sources: 0,
        unfinished: 0,
        connection_controls_pending: 0,
        charged_bytes: 0,
        dropped_context: Default::default(),
        failed_work: Vec::new(),
        unread: Vec::new(),
        resting_pools: Vec::new(),
        entries: vec![],
        next_cursor: None,
    }
}
#[test]
fn withheld_standard_sources_are_machine_visible_without_blocking_pod_readiness() {
    let target = FleetTarget {
        id: "configured-target".into(),
        connection: "private-native-route-canary".into(),
        subject: CollectionSubject::Database,
        shard: "alpha".into(),
        admission_group: "native-group".into(),
        schedules: vec![],
    };
    let inventory = FleetInventory { targets: vec![target] };
    assert!(CollectorHealth::new(&inventory, "alpha").is_err());
    let health = CollectorHealth::for_assignments(&inventory, "alpha").unwrap();
    let summary = MonitoringEnrollmentSummary {
        assigned_targets: 1,
        explicit_schedules: 0,
        automatic: vec![],
        gaps: vec![MonitoringGap {
            target: "configured-target".into(),
            recipe_id: Some("native.baseline".into()),
            reason: MonitoringGapReason::Unqualified,
            cause: None,
        }],
        omitted_gaps: 0,
    };
    health.enrollment(None, "alpha", &summary).unwrap();
    health.outbox(&empty_outbox()).unwrap();
    health.initialized().unwrap();
    let reply = health.reply().unwrap();
    assert!(reply.ready, "informational standard enrollment gaps must not block Kubernetes pod readiness");
    let lines = String::from_utf8(reply.metrics)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("culprit_collector_monitoring_gaps "))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(lines, vec!["culprit_collector_monitoring_gaps 1"]);
    assert!(
        health.enrollment(None, "alpha", &summary).is_err(),
        "startup enrollment cannot reset live attempts or readiness"
    );
    health.source_disabled().unwrap();
    assert!(health.ready().unwrap(), "delivery-only readiness remains independent of missing native profiles");
}

const DATABASE_SCHEDULE: &str = r#"connection="member",target="database-owner",schedule="health""#;
const POOL_SCHEDULE: &str = r#"connection="member",target="pool-owner",schedule="health""#;

fn schedule_attempts(health: &CollectorHealth) -> Vec<String> {
    String::from_utf8(health.reply().unwrap().metrics)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("culprit_collector_schedule_attempts_total{"))
        .map(str::to_owned)
        .collect()
}

fn expected_attempts(pool: u32) -> Vec<String> {
    [(DATABASE_SCHEDULE, 0), (POOL_SCHEDULE, pool)]
        .into_iter()
        .map(|(labels, attempts)| format!("culprit_collector_schedule_attempts_total{{{labels}}} {attempts}"))
        .collect()
}

#[test]
fn database_and_pool_jobs_on_one_connection_keep_independent_health() {
    let schedule = FleetSchedule {
        id: "health".into(),
        every_seconds: 60,
        jitter_seconds: 0,
        collection: ScheduledCollection::Snapshot { dataset: culprit_core::telemetry::SnapshotDataset::Operational },
        budget: CollectionBudget::default(),
    };
    let database = FleetTarget {
        id: "database-owner".into(),
        connection: "member".into(),
        subject: culprit_protocol::CollectionSubject::Database,
        shard: "alpha".into(),
        admission_group: "pool".into(),
        schedules: vec![schedule],
    };
    let mut pool = database.clone();
    pool.id = "pool-owner".into();
    pool.subject = culprit_protocol::CollectionSubject::Shared {
        resource: culprit_model::SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: culprit_model::SharedResourceKind::Pool,
            namespace: culprit_model::NativeIdentity::new("fixture-server"),
            native: culprit_model::NativeIdentity::new("fixture-pool"),
        },
    };
    let health = CollectorHealth::new(&FleetInventory { targets: vec![database, pool] }, "alpha").unwrap();
    let mut event = FleetCollectionEvent {
        target: "pool-owner".into(),
        connection: "unrelated-route".into(),
        schedule: "health".into(),
        work: FleetWork::Capture,
        status: CollectionStatus::Complete,
        native_coverage: None,
        unavailable_sources: vec![],
        cut_lists: vec![],
        capture: None,
        error_code: None,
        diagnostic: None,
        next_allowed_seconds: None,
        gap: None,
        refused_followup: None,
        followup_delay_ms: None,
        past_load: false,
        times: Default::default(),
        untracked_sessions: None,
        hidden_start: None,
        resting_definitions: None,
    };
    health.collection(&event).unwrap();
    assert_eq!(schedule_attempts(&health), expected_attempts(0));
    event.connection = "member".into();
    health.collection(&event).unwrap();
    assert_eq!(schedule_attempts(&health), expected_attempts(1));
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        metrics
            .lines()
            .any(|line| line == format!("culprit_collector_schedule_completed_operations_total{{{POOL_SCHEDULE}}} 1"))
    );
}
