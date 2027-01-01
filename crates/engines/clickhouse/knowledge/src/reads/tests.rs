use std::collections::BTreeSet;

use culprit_model::{
    EngineId, Error, ErrorCode, MissingRight, Roster, SourceContinuity, SourceId, SourceOutcome, SourceState,
    StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial},
    identity::{ActivityScopeBasis, FocusedRequestBinding},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionDescriptionFields, CollectionStop, CollectionTarget, ObservationFrame,
    Sample, SourcePartition, activity::MOST_SESSIONS,
};

use super::{
    current_work::ProcessRow,
    declaration::{Question, ReadBy, SystemRead},
    distributed_regressions::DistributedRegressions,
    distribution_queue::DistributionQueue,
    execution::{ExecutionRow, RecordedExecution},
    execution_pressure::ExecutionPressure,
    failures::{FailureRow, Failures},
    live::LiveProcessRow,
    node_minutes::NodeMinutes,
    node_statements::{NodeStatementRow, NodeStatements},
    plan_comparison::*,
    query_families::*,
    query_log::TimelineRow,
    replicas::Replicas,
    running_statements::RunningStatements,
    sending_stops::{SendingStopRow, SendingStops},
    worker_pool::WorkerPool,
    *,
};
use crate::{evidence::*, health};
use culprit_model::reports::dashboard::TileStatus;

mod acquisition;
mod examples;
mod measured_cost;
#[ts_rs::writer]
mod texts;
/// `dev/shared_check_trial.py --of captured_read_trial/clickhouse` counts the edits of a new read and compiles nothing. So
/// its read is compiled here.
#[path = "../../../../../../dev/captured_read_trial/clickhouse/read.rs"]
mod trial;

pub(crate) const FROM: &str = EXAMPLE_TIME;
const UNTIL: &str = "2026-01-02T03:04:02.000000Z";

/// The rows that a server would send for this read, before anything is made of them.
pub(crate) fn example<R: SystemRead>() -> Vec<R::Sent> {
    serde_json::from_str(R::EXAMPLE).unwrap()
}

/// Every statement of the table, with those that no capture sends.
fn whole_table() -> Vec<Read> {
    macro_rules! listed {
        (
            scan { $($scan:ty;)* }
            poll { $($poll:ty;)* }
            saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
            computed { $($computed:tt)* }
        ) => { vec![$(<$scan>::READ,)* $(<$poll>::READ,)* $(<$read>::READ,)*] };
    }
    every_read! { listed }
}

pub(crate) fn fixture() -> Identity {
    Identity {
        node: "node".into(),
        database: "demo".into(),
        database_uuid: "database-incarnation".into(),
        server_uuid: "server-incarnation".into(),
        server_run: Some("4f0e8f0a-52c1-4f0b-8a63-0f6f3f1f7d21".into()),
        uptime_s: 500,
        version: "24.8.1".into(),
        observed_at: "2026-01-02 03:04:00.000000".into(),
        timezone: "UTC".into(),
    }
}

/// The login may not read the table whose UUID names the run of the server.
fn with_a_nameless_run() -> Identity {
    Identity { server_run: None, ..fixture() }
}

pub(crate) fn roster() -> Roster {
    Roster::new([&culprit_clickhouse_portable::PROFILE], &[]).unwrap()
}

pub(crate) fn saved(
    target: CollectionTarget,
    partition: SourcePartition,
    scope: ReadScope,
    source: &str,
    rows: Vec<ClickHouseObservation>,
    outcomes: Vec<StateSourceCoverage>,
) -> CapturedRead<Operational> {
    let rows = rows
        .into_iter()
        .map(|row| Sample {
            source: SourceId::parse(row.source_name()).unwrap(),
            key: identity_key(&row.identity()).unwrap(),
            observed_at: UtcInstant::parse(FROM).unwrap(),
            row,
        })
        .collect();
    CapturedRead::<Operational> {
        description: CollectionDescriptionFields {
            target,
            partition,
            source: SourceId::parse(source).unwrap(),
            observation: ObservationFrame::Snapshot {
                observed_from: UtcInstant::parse(FROM).unwrap(),
                observed_until: UtcInstant::parse(UNTIL).unwrap(),
                records: outcomes.iter().map(|outcome| outcome.records).sum(),
                sources: outcomes,
            },
            continuity: SourceContinuity::Unverified,
            scope,
        },
        rows,
        read_complete: true,
    }
}

fn database_capture(point: ClickHouseObservation) -> CapturedRead<Operational> {
    let outcome = StateSourceCoverage::collected(point.source_name().into(), 1);
    saved(
        fixture().target("db.example.test", 8443).into(),
        SourcePartition::Target,
        ReadScope::Database,
        CLICKHOUSE_OPERATIONAL_SOURCE,
        vec![point],
        vec![outcome],
    )
}

pub(crate) fn request_at(started_us: i64) -> ClickHouseRequestIdentity {
    ClickHouseRequestIdentity {
        node: "node".into(),
        database: "demo".into(),
        query_id: "query-1".into(),
        started_us,
        ended_us: started_us + 10_000,
    }
}

pub(crate) fn request() -> ClickHouseRequestIdentity {
    request_at(1_767_322_900_000_000)
}

/// A question about [`request`], which wrote into a table.
pub(crate) fn recorded_insert() -> ClickHouseInvestigation {
    ClickHouseInvestigation {
        target: fixture().target("localhost", 8123),
        request: request(),
        mentioned: None,
        table: Some("events".into()),
        earlier_request: None,
    }
}

fn node_minute(minute: i64, cpu: Option<f64>) -> ClickHouseNodeMinute {
    ClickHouseNodeMinute {
        node: "node".into(),
        database: "demo".into(),
        minute,
        quota_cpu_fraction: cpu,
        host_cpu_fraction: None,
        resident_bytes: None,
        cgroup_headroom_bytes: None,
        host_available_bytes: None,
        replica_queue: None,
        queued_merges: None,
        cgroup_memory_limit_bytes: None,
    }
}

pub(crate) fn replica(queue_size: u64) -> ClickHouseReplica {
    ClickHouseReplica {
        node: "node".into(),
        database: "demo".into(),
        table: "events".into(),
        replica_name: "replica".into(),
        is_readonly: 0,
        is_session_expired: 0,
        queue_size,
        oldest_seconds: 0,
        absolute_delay: 0,
        read_seconds: 0,
        readonly_start_seconds: None,
    }
}

/// The collector looks for incidents each minute, and no question may delay that. It reserves the whole time limit of a
/// read, 5 seconds for its start and 2 for its end.
#[test]
fn a_question_about_one_query_fits_between_two_polls() {
    let limits = |kind| {
        let budget = recipes().find(|recipe| recipe.kind == kind).unwrap().budget;
        (budget.statement_timeout_ms, budget.total_timeout_ms)
    };
    let reserved = |kind| 5_000 + limits(kind).1 + 2_000;
    assert_eq!(limits(RecipeKind::Activity), (1_000, 5_000));
    assert_eq!(limits(RecipeKind::RecordedExecution), (5_000, 15_000));
    assert_eq!(limits(RecipeKind::CurrentRequestWork), (1_000, 5_000));
    for question in [RecipeKind::RecordedExecution, RecipeKind::CurrentRequestWork] {
        assert!(reserved(RecipeKind::Activity) + reserved(question) < 60_000, "{question:?}");
    }
}

#[test]
fn inventory_and_recipes_are_derived_from_the_same_reads() {
    let all: Vec<_> = SOURCES.iter().map(|source| source.name).collect();
    let reads = whole_table();
    assert_eq!(all.len(), reads.len(), "the poll has no source of a scan, and the timings of the disks no read");
    assert_eq!(DISK_TIMINGS.needs, ActivityMinutes::READ.source.needs);
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
    assert_eq!(&all[..4], ["tables", "columns", "workload", "system.query_log.timeline"]);
    assert_eq!(all.last(), Some(&culprit_model::coverage::sources::FILE_LATENCY));
    let observed: BTreeSet<_> = OBSERVATION_SOURCES.iter().map(|(_, source)| *source).collect();
    assert_eq!(observed, SAVED_READS.iter().map(|saved| saved.read.source.name).collect(), "what a capture saves");
    assert!(reads.iter().all(|read| SourceId::parse(read.source.name).is_ok()));
    let recipes: Vec<_> = recipes().collect();
    assert!(recipes.iter().flat_map(Recipe::templates).all(|sql| sql.starts_with("/* culprit */")));
    let [poll, question] = [2, 3].map(|at: usize| recipes[at].templates().collect::<Vec<_>>());
    assert_eq!(poll, [IDENTITY_SQL, Activity::READ.statements[0], PROCESS_POLICY_SQL]);
    assert_eq!(question, [IDENTITY_SQL, Activity::READ.statements[0]]);
    assert_ne!(Activity::READ.statements[0], LiveProcesses::READ.statements[0]);
    // Each list may be as long as its line in the table says. Nobody asks about old parts and about an earlier execution at
    // once, and a node has a quarter of an hour of minutes with up to three troubles.
    let whole = |at: usize| recipes[at].reads().iter().map(|read| read.row_limit).sum::<u32>();
    let followup = whole(1) - PlanComparison::READ.row_limit;
    let node = whole(4) - NodeMinutes::READ.row_limit + 15 + 3;
    assert_eq!(
        recipes.iter().map(|recipe| (recipe.id, recipe.budget.max_snapshot_rows)).collect::<Vec<_>>(),
        [
            ("clickhouse.operational", whole(0)),
            ("clickhouse.recorded-execution", followup),
            ("clickhouse.activity", MOST_SESSIONS),
            ("clickhouse.current-request-work", 1),
            ("clickhouse.node-health", node),
        ]
    );
    // Each version comes from the reads, so no two groups share one. The other two recipes send the same single read.
    let versions = [0, 1, 4, 2, 3].map(|at: usize| recipes[at].version);
    assert_eq!(versions[..3].iter().collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(versions[3..], [1, 1]);
    let ordered: Vec<_> = recipes[0].reads().iter().map(|read| read.source.name).collect();
    // A scan reads the same in the same order, and also what still waits for its approval. Two reads only explain an incident.
    let of_a_scan = asked_by_a_scan();
    let in_both = |one: &[&'static str], other: &[&str]| -> Vec<_> {
        one.iter().copied().filter(|name| other.contains(name)).collect()
    };
    assert_eq!(in_both(&ordered, &of_a_scan), in_both(&of_a_scan, &ordered));
    for read in [SendingStops::READ, QueryFamilies::READ] {
        let name = read.source.name;
        assert!(ordered.contains(&name) && !of_a_scan.contains(&name), "{name}");
    }
    // A capture that may not send all of them loses the last ones.
    let early = [
        "system.asynchronous_metric_log",
        "system.metric_log",
        "system.disks",
        "system.part_log.minutes",
        "system.query_log.exceptions",
        "system.parts",
    ];
    assert_eq!(in_both(&ordered, &early), early);
}

/// The log counts the table functions of a query as a database of their own, and loading from `s3()` is work on this one.
const ONLY_THIS_DATABASE: &str =
    "has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function')";

/// The system tables that a statement reads, as often as it names them.
fn tables_of(sql: &str) -> impl Iterator<Item = &str> {
    sql.split("FROM system.")
        .skip(1)
        .map(|rest| rest.split(|end: char| end != '_' && !end.is_alphanumeric()).next().unwrap())
}

#[test]
fn every_list_of_this_databases_queries_has_those_with_a_table_function() {
    let sources = |has: fn(&str) -> bool| -> BTreeSet<_> {
        let such = whole_table().into_iter().filter(|read| read.statements.iter().any(|sql| has(sql)));
        such.map(|read| read.source.name).collect()
    };
    let asked_by_name = "system.query_log.execution";
    let of_every_database = "system.query_log.node-statements";
    // It names its table in its own text, and the log has no database for it.
    let by_its_text = "system.query_log.sending-stops";
    assert_eq!(
        sources(|sql| tables_of(sql).any(|table| table == "query_log") && !sql.contains(ONLY_THIS_DATABASE)),
        BTreeSet::from([asked_by_name, of_every_database, by_its_text])
    );
    // No other statement may go by the databases of a query in its own way.
    assert_eq!(
        sources(|sql| sql.replace(ONLY_THIS_DATABASE, "").replace("system.databases", "").contains("databases")),
        BTreeSet::from([asked_by_name, of_every_database])
    );
}

/// ClickHouse makes up a system table as a whole and in memory, once for each time that a statement names it. The queue
/// of a replica with 100,000 tasks fits into the memory of a read once and not twice.
#[test]
fn a_read_of_a_state_names_each_table_once() {
    let of_a_state = whole_table().into_iter().filter(|read| read.reach == Reach::STATE);
    for sql in of_a_state.flat_map(|read| read.statements) {
        let mut once = BTreeSet::new();
        assert!(tables_of(sql).all(|table| once.insert(table)), "{sql}");
    }
}

/// The sources of the health check, in the order in which a scan reads them.
fn asked_by_a_scan() -> Vec<&'static str> {
    scan::reads_of_a_scan().map(|saved| saved.read.source.name).collect()
}

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    use culprit_protocol::saved_scan::RowUse;
    let read_by = <trial::DetachedParts as SystemRead>::READ_BY;
    assert!(!matches!(read_by, ReadBy::Rows(RowUse::AwaitsCheck(_))));
    let columns = examples::columns(<trial::DetachedParts as SystemRead>::RECIPE.statement.sql[0]).0;
    assert!(columns.into_iter().eq(["database", "node", "parts", "reason", "table"]));
}

#[test]
fn a_scan_reads_every_source_that_the_health_check_needs() {
    let read = asked_by_a_scan();
    for source in crate::evidence::CLICKHOUSE_INCIDENT_SOURCES {
        assert!(read.contains(source), "{source}");
    }
}

#[test]
fn scan_opt_ins_do_not_switch_to_background_reads() {
    // The host accounts for each optional request when the engine declares no satisfying read.
    assert_eq!(SCAN_SOURCES.optional, culprit_protocol::scan_sources::OptionalSources::NONE);
    let named = |reads: &mut dyn Iterator<Item = &'static SavedRead>| -> BTreeSet<_> {
        reads.map(|saved| saved.read.source.name).collect()
    };
    let first = named(&mut RecipeKind::NodeHealth.sent_first());
    assert!(first.is_superset(&["system.asynchronous_metric_log", "system.metric_log.global-worker-queue"].into()));
    // Whether the node is in trouble decides about these.
    let of_a_trouble = ["system.query_log.node-statements", "system.processes.node-statements"].into();
    assert!(named(&mut RecipeKind::NodeHealth.sent()).is_superset(&of_a_trouble) && first.is_disjoint(&of_a_trouble));
    assert_eq!(RecordedExecution::SAVED.asked_for, [RecipeKind::RecordedExecution]);
}

/// Every login may ask them, and they list only what it may see.
const OPEN: [&str; 3] = ["columns", "databases", "tables"];
/// They leave out the tables of the application that the login may not see.
const OF_TABLES: [&str; 12] = [
    "data_skipping_indices",
    "detached_parts",
    "distribution_queue",
    "merges",
    "moves",
    "mutations",
    "parts",
    "parts_columns",
    "projection_parts",
    "replicas",
    "replication_queue",
    "tables",
];

fn right_to_read(statements: &[&str]) -> String {
    // The columns and the UUID of a table of the system are visible to whoever may read that table.
    let of_the_system = ["system.columns WHERE database='system'", "system.tables WHERE database = 'system'"];
    let without = |sql: &&str| of_the_system.iter().fold(sql.to_string(), |sql, list| sql.replace(list, ""));
    let statements = statements.iter().map(without);
    let asked = statements.collect::<Vec<_>>().join("\n");
    let words = asked.split(|letter: char| !(letter.is_alphanumeric() || "._".contains(letter)));
    // A column can follow its table.
    let tables: BTreeSet<_> = words.filter_map(|word| word.strip_prefix("system.")?.split('.').next()).collect();
    let shown = if tables.contains("columns") {
        Some("SHOW COLUMNS")
    } else if OF_TABLES.iter().any(|table| tables.contains(table)) {
        Some("SHOW TABLES")
    } else {
        tables.contains("databases").then_some("SHOW DATABASES")
    };
    let read = tables.into_iter().filter(|table| !OPEN.contains(table)).collect::<Vec<_>>().join(" + ");
    let read = (!read.is_empty()).then(|| format!("SELECT ON system.{read}"));
    shown.map(str::to_owned).into_iter().chain(read).collect::<Vec<_>>().join(" + ")
}

#[test]
fn a_source_and_a_recipe_name_the_right_that_opens_what_their_statements_read() {
    for read in whole_table() {
        let [right] = read.source.needs else { panic!("{} names {:?}", read.source.name, read.source.needs) };
        assert_eq!(right.right, right_to_read(read.statements), "{}", read.source.name);
    }
    for recipe in recipes() {
        let [right] = recipe.rights else { panic!("{} names {:?}", recipe.id, recipe.rights) };
        assert_eq!(right.right, right_to_read(&recipe.templates().collect::<Vec<_>>()), "{}", recipe.id);
    }
}

/// ClickHouse sorts its logs by date and `event_time`. Without that column it goes over the whole day, however few
/// minutes the microseconds ask for.
#[test]
fn a_read_of_a_log_goes_over_no_more_than_the_time_that_it_asks_for() {
    let count =
        |statement: &str, parts: &[&str]| parts.iter().map(|part| statement.matches(part).count()).sum::<usize>();
    for (read, statement) in
        whole_table().into_iter().flat_map(|read| read.statements.iter().map(move |statement| (read, statement)))
    {
        let logs = statement.split("FROM system.").skip(1).filter_map(|rest| rest.split_whitespace().next());
        let logs = logs.filter(|table| table.ends_with("_log")).count();
        let (from, until) = (["event_time >= ", "event_time = "], ["event_time < ", "event_time <= ", "event_time = "]);
        assert_eq!((count(statement, &from), count(statement, &until)), (logs, logs), "{}", read.source.name);
    }
}

#[test]
fn coverage_distinguishes_permission_denied_partial_and_completed_zero() {
    let denied = Error::new(ErrorCode::PermissionDenied, culprit_model::message!("provider.clickhouse.response"));
    let source = &Replicas::READ;
    let failure = Availability::settled_failure(culprit_protocol::SourceShutdown::Quiescent, &denied, source).unwrap();
    assert_eq!(failure.coverage(source).state, SourceState::Unavailable);
    assert_eq!(failure.coverage(source).error_code, Some(ErrorCode::PermissionDenied));
    let right = MissingRight::Named { rights: vec!["SHOW TABLES + SELECT ON system.replicas".into()] };
    assert_eq!(failure.coverage(source).missing_right, Some(right), "only what this source needs");
    assert!(Availability::settled_failure(culprit_protocol::SourceShutdown::Unconfirmed, &denied, source).is_none());
    let empty = Availability::Observed { records: 0, part: None }.coverage(source);
    let partial =
        Availability::Observed { records: 0, part: Some(SourcePart::FirstRows { of: None }) }.coverage(source);
    assert_eq!(empty.state, SourceState::Empty);
    assert_eq!(partial.state, SourceState::Partial);
    let outcome = |coverage: StateSourceCoverage| SourceOutcome {
        source: SourceId::parse(&coverage.source).unwrap(),
        state: coverage.state,
        reason: None,
    };
    for (coverage, expected) in [
        (empty, TileStatus::Info),
        (partial, TileStatus::Unavailable),
        (failure.coverage(source), TileStatus::Unavailable),
    ] {
        assert_eq!(health::operational_dashboard(&[], &[outcome(coverage)], None, "ClickHouse").1.status, expected);
    }
    let collected = outcome(Availability::Observed { records: 1, part: None }.coverage(source));
    let zero = ClickHouseObservation::Replica(replica(0));
    let (_, tile) = health::operational_dashboard(&[zero], &[collected], None, "ClickHouse");
    assert_eq!(tile.status, TileStatus::Info);
    assert_eq!(
        tile.takeaway,
        culprit_model::t!("provider.clickhouse.replication.observed", replicas = "1", queued = "0")
    );
}

#[test]
fn valid_read_proves_owner_scope_and_closed_clock_before_meaning() {
    let roster = roster();
    let clock = fixture().clock().unwrap().timestamp();
    let check = |read: &CapturedRead<Operational>| {
        check_operational(read, &read.description.target, &read.description.partition, &roster).is_ok()
    };
    let mut read = database_capture(node_minute(clock - 60, Some(0.0)).into());
    assert!(check(&read));
    assert!(
        check_operational(
            &read,
            &fixture().target("other.example.test", 8443).into(),
            &SourcePartition::Target,
            &roster
        )
        .is_err()
    );
    read.rows[0].row = node_minute(clock, Some(0.0)).into();
    assert!(!check(&read));
    let mut point = node_minute(clock - 60, None);
    point.node = "other-node".into();
    read.rows[0].row = point.into();
    assert!(!check(&read));
    read.rows[0].row = node_minute(clock - 60, None).into();
    if let CollectionTarget::Database(target) = &mut read.description.target {
        target.engine = EngineId::from_static("other");
    }
    assert!(!check(&read));
}

#[test]
fn restored_health_samples_keep_native_time_and_close_at_the_settled_clock() {
    use culprit_protocol::{ObservedSample, ObservedSourceId};

    let minute = fixture().clock().unwrap().timestamp() - 60;
    let original = database_capture(node_minute(minute, Some(0.0)).into());
    let row = &original.rows[0];
    let source = ObservedSourceId::new(row.source.as_str());
    let sample = || ObservedSample::plain(&source, &row.key, culprit_model::MeasurementScope::Server);
    let restored =
        Operational::bind_snapshot(original.description.clone(), [(sample(), Some(&row.row))], true).unwrap();
    assert_eq!(restored.rows[0].observed_at.as_str(), UNTIL);
    assert_eq!(restored.rows[0].row, row.row);
    assert_eq!(restored.rows[0].key, row.key);
    let frame = &original.description;
    assert!(check_operational(&restored, &frame.target, &frame.partition, &roster()).is_ok());
    assert!(Operational::bind_snapshot(frame.clone(), [(sample(), None)], true).is_err());
    let mut relabelled = sample();
    relabelled.scope = culprit_model::MeasurementScope::Database;
    assert!(Operational::bind_snapshot(frame.clone(), [(relabelled, Some(&row.row))], true).is_err());
    let repeated = [(sample(), Some(&row.row)), (sample(), Some(&row.row))];
    assert!(Operational::bind_snapshot(frame.clone(), repeated, false).is_err());
    let mut wrong = frame.clone();
    wrong.source = SourceId::parse(CLICKHOUSE_NODE_SOURCE).unwrap();
    assert!(Operational::bind_snapshot(wrong, [(sample(), Some(&row.row))], true).is_err());
}

#[test]
fn original_scope_uses_only_the_source_declared_for_its_target() {
    let owner = fixture();
    let database = CollectionTarget::Database(owner.target("db.example.test", 8443));
    let node = CollectionTarget::Shared(owner.node_identity());
    assert_eq!(
        ReadScope::bind_operational(&database, CLICKHOUSE_OPERATIONAL_SOURCE, None).unwrap(),
        ReadScope::Database
    );
    assert_eq!(ReadScope::bind_operational(&node, CLICKHOUSE_NODE_SOURCE, None).unwrap(), ReadScope::Node);
    assert!(ReadScope::bind_operational(&database, CLICKHOUSE_NODE_SOURCE, None).is_err());
    assert!(ReadScope::bind_operational(&node, CLICKHOUSE_OPERATIONAL_SOURCE, None).is_err());
}

#[test]
fn shared_node_requires_native_member_and_epoch() {
    let roster = roster();
    let owner = fixture();
    let node = owner.node_identity();
    let point = node_minute(owner.clock().unwrap().timestamp() - 60, Some(0.0));
    let mut read = saved(
        CollectionTarget::Shared(node.clone()),
        SourcePartition::InstanceLocal { member: Some(node), epoch: Some("42".into()) },
        ReadScope::Node,
        CLICKHOUSE_NODE_SOURCE,
        vec![point.into()],
        vec![StateSourceCoverage::collected(NodeMinutes::READ.source.name.into(), 1)],
    );
    assert!(check_operational(&read, &read.description.target, &read.description.partition, &roster).is_ok());
    if let SourcePartition::InstanceLocal { epoch, .. } = &mut read.description.partition {
        *epoch = None;
    }
    assert!(check_operational(&read, &read.description.target, &read.description.partition, &roster).is_err());
}

#[test]
fn a_positive_fault_is_reported_despite_partial_coverage() {
    use health::check::{decision, select_cases, verdict, words};

    let mut failed = replica(0);
    failed.is_readonly = 1;
    let points = [ClickHouseObservation::Replica(failed)];
    assert_eq!(points[0].incident(), Some(ClickHouseIncident::ReplicaReadOnly));
    let mut cases = select_cases(None::<&culprit_model::workload::Workload>, &[&points[0]]);
    assert_eq!(cases.len(), 1);
    let decision = decision(cases.pop().unwrap());
    let verdict = verdict(&decision.case);
    let words = words(&decision.case);
    assert_eq!(verdict.severity, culprit_model::Severity::High);
    assert_eq!(decision.subject.kind, culprit_model::finding::SubjectKind::Table);
    assert_eq!(decision.subject.name, "demo.events");
    assert_eq!(decision.evidence.impact.score, culprit_check_kit::ScoreBasis::Explicit(45.0));
    let (health, replication) = health::operational_dashboard(
        &points,
        &[],
        Some((verdict.severity, culprit_model::i18n::LocalizedText::engine(words.title.clone()))),
        "ClickHouse",
    );
    assert_eq!(health.status, TileStatus::Bad);
    assert_eq!(replication.status, TileStatus::Watch);
    let covered = crate::evidence::CLICKHOUSE_INCIDENT_SOURCES
        .iter()
        .map(|name| SourceOutcome { source: SourceId::parse(name).unwrap(), state: SourceState::Empty, reason: None })
        .collect::<Vec<_>>();
    assert_eq!(health::operational_dashboard(&[], &covered, None, "ClickHouse").0.status, TileStatus::Info);
}

/// `uptime()` has whole seconds, so two looks at the same server don't agree when it was started.
#[test]
fn every_later_look_knows_the_server_by_the_mark_of_the_first_one() {
    const TENTH: i64 = 100_000;
    let mark = fixture().clock().unwrap().timestamp_micros().div_euclid(30_000_000) * 30_000_000;
    let look = |start: i64, at: i64| {
        let observed_at = parameter(chrono::DateTime::from_timestamp_micros(at).unwrap());
        let owner = Identity { observed_at, uptime_s: ((at - start) / 1_000_000) as u32, ..with_a_nameless_run() };
        ActivityClocks::read(&owner, &owner).unwrap()
    };
    for start in (-35..=5).map(|tenths| mark + tenths * TENTH) {
        assert!(look(start, start + 33_000_000).server_witness().is_some(), "started at {start}: no longer wait");
        for first in (0..10).map(|tenths| start + 40_000_000 + tenths * TENTH) {
            let known_by = look(start, first).server_witness().unwrap();
            for later in (0..10).map(|tenths| first + tenths * TENTH) {
                assert!(look(start, later).is_still(&known_by), "started at {start}, seen at {first} and {later}");
            }
            let restarted = look(first + TENTH, first + 90_000_000);
            assert!(!restarted.is_still(&known_by), "the next run of the server");
        }
    }
}

/// Two polls choose their names for the run without each other. With a mark that only works if they look at the same part of
/// a second. A server that names its run itself has one name, and the name is there from its first second on.
#[test]
fn every_capture_has_the_same_name_for_one_run_of_a_server_and_another_one_for_the_next() {
    const TENTH: i64 = 100_000;
    let mark = fixture().clock().unwrap().timestamp_micros().div_euclid(30_000_000) * 30_000_000;
    let look = |run: Option<&str>, start: i64, at: i64| {
        let observed_at = parameter(chrono::DateTime::from_timestamp_micros(at).unwrap());
        let uptime_s = ((at - start) / 1_000_000) as u32;
        let owner = Identity { observed_at, uptime_s, server_run: run.map(str::to_owned), ..fixture() };
        ActivityClocks::read(&owner, &owner).unwrap()
    };
    let (own, next) = (fixture().server_run, "9b1de0c7-6d0e-4b57-9a35-2f9c1d7e4a10");
    let names = |run: Option<&str>, start: i64| -> BTreeSet<Option<String>> {
        let polls = (0..200).map(|tenths| start + 40_000_000 + tenths * 7 * TENTH);
        polls.map(|at| look(run, start, at).server_witness()).collect()
    };
    let mut changing = 0;
    for start in (-35..=5).map(|tenths| mark + tenths * TENTH) {
        assert_eq!(names(own.as_deref(), start), [own.clone()].into(), "started at {start}");
        assert_eq!(look(own.as_deref(), start, start + TENTH).server_witness(), own, "in its first second");
        changing += usize::from(names(None, start).len() > 1);
        let restarted = look(Some(next), start + 40 * TENTH, start + 90_000_000);
        assert!(!restarted.is_still(own.as_deref().unwrap()) && restarted.is_still(next));
        // The login can get or lose the right to see the table.
        let marked = look(None, start, start + 40_000_000).server_witness().unwrap();
        assert!(look(own.as_deref(), start, start + 50_000_000).is_still(&marked));
    }
    assert!(changing > 0, "these starts are beside a mark");
}

/// ClickHouse says so of a database that has no UUID for its tables. No read may fail because of that.
#[test]
fn a_server_without_a_name_for_its_run_is_known_by_the_mark() {
    for nothing in [None, Some("00000000-0000-0000-0000-000000000000".to_owned())] {
        let owner = Identity { server_run: nothing, ..fixture() };
        let clocks = ActivityClocks::read(&owner, &owner).unwrap();
        let marked = clocks.server_witness().unwrap();
        assert!(marked.parse::<i64>().is_ok() && clocks.is_still(&marked));
        let named = ActivityClocks::read(&fixture(), &owner).unwrap();
        assert_eq!(named.server_witness(), fixture().server_run, "one of the two looks says it");
    }
    let next = Identity { server_run: Some("9b1de0c7-6d0e-4b57-9a35-2f9c1d7e4a10".into()), ..fixture() };
    assert!(ActivityClocks::read(&fixture(), &next).is_err(), "it was started again between the two looks");
}

/// A request of [`process`] on a server that has run for a long time, as a list shows it that is read at this time. The list
/// reads how long the request has run up to `late` after its own time.
fn running(started_us: i64, at: i64, late: i64) -> (ActivityClocks, ProcessRow) {
    let observed_at = parameter(chrono::DateTime::from_timestamp_micros(at).unwrap());
    let owner = Identity { observed_at, uptime_s: 86_400, ..fixture() };
    let elapsed_us = at + late - started_us;
    (ActivityClocks::read(&owner, &owner).unwrap(), ProcessRow { elapsed_us, started_us: at - elapsed_us, ..process() })
}

/// So much two polls beside a busy server differed about the start of one request, measured on 23.8 to 26.12.
const LATE: i64 = 60_000;

/// A poll has nothing of the one before it. So they have to find the same mark without each other, and the follow-up too.
#[test]
fn every_later_look_knows_the_request_by_the_mark_of_the_first_one() {
    const TENTH: i64 = 100_000;
    let midnight = fixture().clock().unwrap().timestamp_micros().div_euclid(60_000_000) * 60_000_000;
    let mut with_two_marks = 0;
    for start in (0..=300).map(|tenths| midnight + tenths * TENTH) {
        let mut marks = BTreeSet::new();
        for (at, late) in (0..40).map(|tenths| (start + 17_000_000 + tenths * 7 * TENTH, LATE * (tenths % 4) / 3)) {
            let (clocks, row) = running(start, at, late);
            marks.insert(row.activity(&clocks, UNTIL).expect("no longer wait").actor);
        }
        with_two_marks += marks.len() - 1;
        for original in &marks {
            for (at, late) in
                (0..10).flat_map(|tenths| [0, LATE].map(|late| (start + 20_000_000 + tenths * TENTH, late)))
            {
                let (binding, work) = running(start, at, late).1.focused(original, UNTIL).unwrap();
                assert_eq!(binding, FocusedRequestBinding::Matched, "started at {start}, seen at {at}");
                assert!(work.unwrap().is_valid());
            }
            let next = running(start + 17_100_000, start + 90_000_000, 0).1;
            let (binding, work) = next.focused(original, UNTIL).unwrap();
            assert_eq!(binding, FocusedRequestBinding::ParticipantChanged, "the next one with its ID");
            assert!(work.is_none());
        }
    }
    // Each of them began within a few hundredths of a second of the moment from which a request gets the next mark.
    assert_eq!(with_two_marks, 2, "of the 301 starts");
}

/// A request that has run for 45 seconds on the server of [`fixture`].
fn process() -> ProcessRow {
    let Identity { node, database, .. } = fixture();
    ProcessRow {
        maintenance: String::new(),
        application: "nightly".into(),
        host: "::ffff:10.0.0.7".into(),
        statement: "SELECT count() FROM orders WHERE buyer = 'value of a customer'".into(),
        statement_complete: 1,
        node,
        database,
        user: "reader".into(),
        query_id: "query".into(),
        started_us: fixture().clock().unwrap().timestamp_micros() - 45_000_000,
        elapsed_us: 45_000_000,
        read_rows: 0,
        read_bytes: 0,
        written_rows: 0,
        written_bytes: 0,
        memory_bytes: None,
        cpu_us: Some(0),
        slept_us: None,
    }
}

/// Another one at the same time.
fn ran_for(elapsed_us: i64) -> ProcessRow {
    let process = process();
    ProcessRow { started_us: process.started_us + process.elapsed_us - elapsed_us, elapsed_us, ..process }
}

/// The poll then says that it doesn't have every request. Of one that has just begun it says nothing.
#[test]
fn a_running_request_without_a_start_or_a_duration_is_a_gap() {
    let clocks = ActivityClocks::read(&fixture(), &fixture()).unwrap();
    let unnamed = |row: ProcessRow| row.activity(&clocks, UNTIL).unwrap_err();
    assert_eq!(unnamed(ran_for(1_000_000)), Unnamed::JustBegun);
    for (started_us, elapsed_us) in [(0, 45_000_000), (process().started_us, 0), (process().started_us, -1)] {
        assert_eq!(unnamed(ProcessRow { started_us, elapsed_us, ..process() }), Unnamed::Unusable);
    }
}

#[test]
fn activity_witness_cannot_bind_a_reused_request_or_restarted_node() {
    let before = fixture();
    let after = Identity { observed_at: "2026-01-02 03:04:01.000000".into(), uptime_s: 501, ..before.clone() };
    let clocks = ActivityClocks::read(&before, &after).unwrap();
    assert_eq!(clocks.server_started_at(), UtcInstant::parse("2026-01-02T02:55:40Z").ok(), "500 seconds before");
    let process = process();
    let point = process.activity(&clocks, UNTIL).unwrap();
    assert!(point.is_valid());
    let old_key = culprit_model::plan::digest(
        &serde_json::to_vec(&(&point.actor, &point.statement_identity, &point.database, "session-database")).unwrap(),
    );
    assert_eq!(point.key().unwrap(), old_key);
    assert_eq!(point.work.cpu_us.unwrap().get(), 0);
    assert!(point.work.memory_bytes.is_none());
    let row = point.clone().into_activity_row::<(), ()>();
    assert_eq!(row.key, point.actor);
    assert_eq!(row.statement_identity.as_ref(), Some(&point.statement_identity));
    assert_eq!(row.elapsed_ms, Some(culprit_model::Counter::new(45_000)));
    assert_eq!(row.blocking_status, culprit_protocol::ActivityBlockingStatus::Unknown);
    let counters = row.request_counters.unwrap().resources.unwrap();
    assert_eq!(counters.elapsed_us.get(), 45_000_000);
    assert_eq!(counters.cpu_us.map(culprit_model::Counter::get), Some(0));
    assert_eq!(counters.memory_bytes, None);
    for (slept_us, pauses) in
        [(None, false), (Some(22_400_000), false), (Some(22_500_000), true), (Some(90_000_000), true)]
    {
        let point = ProcessRow { slept_us, ..process.clone() }.activity(&clocks, UNTIL).unwrap();
        let row = point.into_activity_row::<(), ()>();
        assert_eq!(row.is_pausing(), pauses, "slept for {slept_us:?} of 45 seconds");
    }
    let repeated = ran_for(2_000_000);
    let (binding, work) = repeated.focused(&point.actor, UNTIL).unwrap();
    assert_eq!(binding, FocusedRequestBinding::ParticipantChanged);
    assert!(work.is_none());
    let set_back = ProcessRow { started_us: process.started_us - 60_000_000, ..process };
    assert!(set_back.focused(&point.actor, UNTIL).is_err(), "the clock of the server says that it isn't there yet");
    let restarted = Identity { uptime_s: 1, ..after };
    assert!(ActivityClocks::read(&before, &restarted).is_err());
}

/// The list has no sessions, and its user can run many queries at a time. So the query has a name of its own, and whoever
/// sent it stands beside it.
#[test]
fn a_running_query_says_who_sent_it_and_shows_its_text_only_if_that_is_whole() {
    let clocks = ActivityClocks::read(&fixture(), &fixture()).unwrap();
    let point = |process: ProcessRow| process.activity(&clocks, UNTIL).unwrap();
    let whole = point(process());
    let row = whole.clone().into_activity_row::<(), ()>();
    assert!(row.key.is_a_query() && row.key.session.id == process().query_id);
    let client = row.client.as_ref().unwrap();
    let said = [&client.user, &client.application, &client.host].map(|name| name.as_ref().unwrap().to_string());
    assert_eq!(said, ["reader", "nightly", "10.0.0.7"]);
    let text = row.statement.whole_text().unwrap();
    assert!(text.starts_with("SELECT count() FROM orders") && !text.contains("value of a customer"), "{text}");
    let cut = ProcessRow { statement: String::new(), statement_complete: 0, ..process() };
    assert_eq!(point(cut).statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });

    let secret = ProcessRow { user: "password=hunter2".into(), application: "password=hunter2".into(), ..process() };
    let mut shared = point(secret);
    shared.redact_for_sharing().unwrap();
    assert!(shared.is_valid());
    assert!(!serde_json::to_string(&shared).unwrap().contains("hunter2"));
}

#[test]
fn the_recorded_request_must_match_its_typed_focus_before_it_is_interpreted() {
    let roster = roster();
    let target = fixture().target("db.example.test", 8443);
    let focus = ClickHouseInvestigation {
        target: target.clone(),
        request: ClickHouseRequestIdentity {
            node: "node".into(),
            database: "demo".into(),
            query_id: "query-1".into(),
            started_us: 1_767_322_900_000_000,
            ended_us: 1_767_322_900_010_000,
        },
        mentioned: None,
        table: None,
        earlier_request: None,
    };
    let database = CollectionTarget::Database(target.clone());
    assert!(focus.matches_capture(CLICKHOUSE_OPERATIONAL_SOURCE, &database, &SourcePartition::Target));
    assert!(!focus.matches_capture(CLICKHOUSE_NODE_SOURCE, &database, &SourcePartition::Target));
    let local =
        SourcePartition::InstanceLocal { member: Some(fixture().node_identity()), epoch: Some("generation".into()) };
    assert!(local.is_qualified());
    assert!(!focus.matches_capture(CLICKHOUSE_OPERATIONAL_SOURCE, &database, &local));
    let mut replacement = target.clone();
    replacement.incarnation = Some("replacement-incarnation".into());
    assert!(ReadScope::bind_operational(&replacement.into(), CLICKHOUSE_OPERATIONAL_SOURCE, Some(&focus)).is_err());
    let point = ClickHouseExecution {
        focus: focus.request.clone(),
        tables: vec![],
        endpoint: None,
        family: "42".into(),
        client: None,
        statement: None,
        outcome: "QueryFinish".into(),
        exception_code: 0,
        query_duration_ms: 10,
        read_rows: 0,
        read_bytes: 0,
        written_rows: 0,
        written_bytes: 0,
        memory_usage: 0,
        profile: Default::default(),
    };
    let mut read = saved(
        target.into(),
        SourcePartition::Target,
        ReadScope::RecordedRequest { focus: Box::new(focus) },
        CLICKHOUSE_OPERATIONAL_SOURCE,
        vec![point.clone().into()],
        vec![StateSourceCoverage::collected(RecordedExecution::READ.source.name.into(), 1)],
    );
    let check = |read: &CapturedRead<Operational>| {
        check_operational(read, &read.description.target, &read.description.partition, &roster).is_ok()
    };
    assert!(check(&read));
    let mut other = point;
    other.focus.query_id = "query-2".into();
    read.rows[0].row = other.into();
    read.rows[0].key = identity_key(&read.rows[0].row.identity()).unwrap();
    assert!(!check(&read));
}

#[test]
fn a_sample_belongs_to_its_run_only_while_that_could_run() {
    let focus = |mentioned| ClickHouseInvestigation {
        target: fixture().target("db.example.test", 8443),
        request: ClickHouseRequestIdentity {
            node: "node".into(),
            database: "demo".into(),
            query_id: "query-1".into(),
            started_us: 1_767_322_900_000_000,
            ended_us: 1_767_322_900_010_000,
        },
        mentioned,
        table: None,
        earlier_request: None,
    };
    let fits = |mentioned: Option<ClickHouseMention>, query_id: &str, after_us: i64| {
        let focus = focus(mentioned);
        let sample = ClickHouseObservation::QuerySample(ClickHouseQuerySample {
            node: "node".into(),
            database: "demo".into(),
            query_id: query_id.into(),
            sampled_us: focus.request.started_us + after_us,
            memory_usage: 1,
            peak_memory_usage: 1,
            sort_spills: 0,
            aggregation_spills: 0,
        });
        let mut read = database_capture(sample.clone());
        read.description.scope = ReadScope::RecordedRequest { focus: Box::new(focus) };
        operational_point_fits(&read.description, &sample)
    };
    assert_eq!([-1, 0, 10_000, 10_001].map(|after| fits(None, "query-1", after)), [false, true, true, false]);
    assert!(!fits(None, "query-2", 0));
    // Another record names the run without its times, so it can have begun long before.
    assert!(fits(Some(ClickHouseMention::Ran), "query-1", -60_000_000));
    assert!(!fits(Some(ClickHouseMention::Ran), "query-2", -60_000_000));
}

#[test]
fn a_stop_belongs_to_a_capture_that_began_after_it() {
    let ClickHouseObservation::SendingStop(row) = crate::test_capture::sending_stop("events", "ops") else {
        unreachable!()
    };
    let from_us = culprit_model::parse_utc_instant(FROM).unwrap().timestamp_micros();
    let fits = |ended_us: i64| {
        let row = ClickHouseObservation::SendingStop(ClickHouseSendingStop { ended_us, ..row.clone() });
        operational_point_fits(&database_capture(row.clone()).description, &row)
    };
    assert_eq!([from_us - 1, from_us].map(fits), [true, false]);
}

#[test]
fn the_record_of_a_run_says_who_ran_it_and_has_its_text_only_if_that_is_whole() {
    let request = ClickHouseRequestIdentity {
        node: "node".into(),
        database: "demo".into(),
        query_id: "query-1".into(),
        started_us: 1_767_322_900_000_000,
        ended_us: 1_767_322_900_010_000,
    };
    let asked = ClickHouseInvestigation {
        target: fixture().target("db.example.test", 8443),
        request: request.clone(),
        mentioned: None,
        table: None,
        earlier_request: None,
    };
    let recorded = |host: &str, application: &str, (statement, complete, closed): (&str, u8, u8)| {
        let row: ExecutionRow = serde_json::from_value(serde_json::json!({
            "node": "node", "query_id": "query-1", "started_us": request.started_us, "ended_us": request.ended_us,
            "endpoint": null, "family": "42", "outcome": "QueryFinish", "exception_code": 0, "exception_name": "OK",
            "query_duration_ms": 10, "read_rows": 0, "read_bytes": 0, "written_rows": 0, "written_bytes": 0,
            "memory_usage": 0, "profile": {}, "tables": [], "user": "shop", "application": application, "host": host,
            "statement": statement, "statement_complete": complete, "statement_closed": closed,
        }))
        .unwrap();
        row.observation(&asked).unwrap()
    };
    let whole = "SELECT count() FROM orders WHERE id IN (?..) AND name = ? LIMIT ?";
    let run = recorded("::ffff:10.0.0.7", "checkout", (whole, 1, 1));
    let client = run.client.unwrap();
    let said = [client.application, client.user, client.host].map(|name| name.unwrap().to_string());
    assert_eq!(said, ["checkout", "shop", "10.0.0.7"]);
    let shown = "SELECT count() FROM orders WHERE id IN (?) AND name = ? LIMIT ?";
    assert_eq!(run.statement.unwrap().whole_text(), Some(shown));

    for nowhere in ["::", "::ffff:0.0.0.0"] {
        let client = recorded(nowhere, "", (whole, 1, 1)).client.unwrap();
        assert_eq!((client.application, client.host), (None, None), "{nowhere}");
    }

    use PayloadUnavailable::{Missing, Oversized, RedactionFailed};
    for (text, reason) in [
        // The log or the read has only a part of it.
        (("", 0, 1), Oversized),
        (("", 0, 0), Oversized),
        // The server came to a quote or a comment that never ends.
        (("", 1, 0), RedactionFailed),
        // It reads what follows a dollar quote without an end as names, and among them is a value.
        (("SELECT count() FROM orders WHERE name = $tag$private", 1, 1), RedactionFailed),
        (("SELECT count() FROM orders WHERE name = 'private", 1, 1), RedactionFailed),
        (("", 1, 1), Missing),
    ] {
        let statement = recorded("::1", "checkout", text).statement.unwrap();
        assert_eq!(statement, DefinitionPayload::Unavailable { reason }, "{text:?}");
    }
}

#[test]
fn a_measured_zero_minute_is_present_without_proving_pressure() {
    let last = fixture().clock().unwrap().timestamp();
    let minutes =
        |value| (1..=5).map(|minutes_back| node_minute(last - minutes_back * 60, value).into()).collect::<Vec<_>>();
    assert!(ClickHouseNodePressure::latest(&minutes(Some(0.0)), last, 500).is_empty());
    assert!(ClickHouseNodePressure::latest(&minutes(None), last, 500).is_empty());
    let pressure = ClickHouseNodePressure::latest(&minutes(Some(0.95)), last, 500);
    assert_eq!(pressure.len(), 1);
    assert_eq!(pressure[0].incident(), Some(ClickHouseIncident::SustainedCpu));
    let ClickHouseObservation::NodePressure(row) = &pressure[0] else { panic!("the pressure of a node") };
    assert!(row.is_valid());
    assert!(!ClickHouseNodePressure { first_minute: row.first_minute + 1, ..row.clone() }.is_valid());
    assert!(!ClickHouseNodePressure { values: [0.0; 5], ..row.clone() }.is_valid());
    // The node verdict may be shown on a shared-node panel, but never grades this database.
    assert!(health::check::select_cases(None::<&culprit_model::workload::Workload>, &[&pressure[0]]).is_empty());
    assert!(ClickHouseNodePressure::latest(&minutes(Some(0.95))[1..], last, 500).is_empty());
    assert!(ClickHouseNodePressure::latest(&minutes(Some(0.95)), last, 60).is_empty());
}

#[test]
fn pruning_plan_output_requires_clickhouse_25_9() {
    assert!(!supports_pruning_plan_output("24.8.1"));
    assert!(!supports_pruning_plan_output("25.8.9"));
    assert!(supports_pruning_plan_output("25.9.0"));
    assert!(supports_pruning_plan_output("25.10.1.2"));
}

#[test]
fn a_read_waits_for_a_lock_to_the_end_where_giving_up_would_let_a_change_in() {
    for version in ["", "unknown", "23.8.4.69", "24.7.99", "24.8.13"] {
        assert!(!can_give_up_a_lock(version), "{version}");
    }
    for version in ["24.8.14.39", "24.9.1", "25.8.33.6", "26.11.5.8"] {
        assert!(can_give_up_a_lock(version), "{version}");
    }
}

#[test]
fn the_operational_header_must_name_a_source_of_the_database_read() {
    let accepted = |name: &str| {
        let read = saved(
            fixture().target("db.example.test", 8443).into(),
            SourcePartition::Target,
            ReadScope::Database,
            CLICKHOUSE_OPERATIONAL_SOURCE,
            vec![],
            vec![StateSourceCoverage::collected(name.into(), 0)],
        );
        check_operational_header(&read.description).is_ok()
    };
    assert!(accepted(Replicas::READ.source.name));
    assert!(!accepted("system.other"));
    assert!(!accepted(RecordedExecution::READ.source.name));
}
