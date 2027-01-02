use culprit_model::catalog::{
    ForeignKey, IndexStat, IndexUsageScope, Setting, StatisticsInfo, TableStat, TableStorage,
};
use culprit_model::check_evidence::CheckEvidence;
use culprit_model::coverage::sources;
use culprit_model::engine_access::EngineAccess;
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::{
    DeadlockReport, NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan,
};
use culprit_model::posture::{POSTURE_SOURCE, PostureSnapshot};
use culprit_model::resources::{FileIo, FileIoContext, Pressure, Signal, SignalStatus, SignalUnit, signal_id};
use culprit_model::waits::{QueryWaitCoverage, WaitClass, WaitStat};
use culprit_model::workload::{
    DistributionPopulation, ParallelWorkerCounts, PlanVariant, QueryCosts, QueryStat, QueryTrend, RequestEvidence,
    RuntimeDistribution, RuntimeDistributionIssue, RuntimeDistributionOrigin, RuntimePopulation,
    RuntimePopulationCatalog, RuntimePopulationMembership, RuntimeQuantile, Spread, StatementTemporaryWork, Timeline,
    TimelineSource, Workload,
};
use culprit_model::{
    Capability, Counter, Coverage, Environment, FileKind, LocalizedText, MeasurementScope, MissingCapability,
    NativeIdentity, ServerInfo, SharedResourceIdentity, SharedResourceKind, SignalScope, SnapshotBase,
    SnapshotBaseFields, Source, SourceId, SourceOutcome, SourceState, UtcInstant, format, message, t,
};

use super::{
    Beside, EvidencePolicy, NeededBy, Observation, OwnAnswer, PostureMeasure, QueryMeasure, Requirement,
    RoomForRequests, ScanEvidenceSource, TableMeasure, assess_in, assess_with, comparable_plans,
    index_catalog_for_table_with, index_catalog_with, parameter_spread_is_measured, timeline_problem,
    variance_is_measured,
};
use crate::{
    PlansOfDay,
    own_gaps::{EngineEvidence, GapAnswers, OwnGaps},
    test_support::{ScanFixture, profile},
};

/// Three made-up engines. The own facts of each say one thing about its scans.
struct UnknownRole;
struct Unsharded;
struct Retries;

impl OwnGaps<SnapshotBase> for UnknownRole {
    fn settings_problem(_: &SnapshotBase) -> Option<LocalizedText> {
        Some(LocalizedText::engine("role qualification missing"))
    }
    fn index_catalog_problem(_: &SnapshotBase, _: &dyn Fn(&str, &str) -> bool) -> Option<LocalizedText> {
        None
    }
    fn counts_retries(_: &SnapshotBase, _: &str) -> bool {
        false
    }
}

impl OwnGaps<SnapshotBase> for Unsharded {
    fn settings_problem(_: &SnapshotBase) -> Option<LocalizedText> {
        None
    }
    fn index_catalog_problem(_: &SnapshotBase, judged: &dyn Fn(&str, &str) -> bool) -> Option<LocalizedText> {
        judged("app", "orders").then(|| LocalizedText::engine("sharding metadata missing"))
    }
    fn counts_retries(_: &SnapshotBase, _: &str) -> bool {
        false
    }
}

impl OwnGaps<SnapshotBase> for Retries {
    fn settings_problem(_: &SnapshotBase) -> Option<LocalizedText> {
        None
    }
    fn index_catalog_problem(_: &SnapshotBase, _: &dyn Fn(&str, &str) -> bool) -> Option<LocalizedText> {
        None
    }
    fn counts_retries(_: &SnapshotBase, query_id: &str) -> bool {
        query_id == "q1"
    }
}

fn with_own<Own: OwnGaps<SnapshotBase>>(policy: EvidencePolicy) -> EngineEvidence<SnapshotBase> {
    EngineEvidence { policy, own: Some(GapAnswers::of::<Own>()) }
}

fn fields() -> SnapshotBaseFields {
    SnapshotBaseFields {
        id: "00000000-0000-0000-0000-000000000002".into(),
        connection: "fixture".into(),
        environment: Environment::Development,
        taken_at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
        duration_ms: 10.0,
        server: ServerInfo {
            engine: profile::ID,
            product: "fixture".into(),
            version: "1.0".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "orders".into(),
            database_size_bytes: None,
            started_at: Some("2026-10-01T12:00:00Z".into()),
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        },
        identity: None,
        runtime_populations: None,
        workload: None,
        query_families: Vec::new(),
        tables: Vec::new(),
        indexes: Vec::new(),
        columns: Vec::new(),
        foreign_keys: Vec::new(),
        missing_indexes: Vec::new(),
        statistics: Vec::new(),
        constraints: Vec::new(),
        histograms: None,
        settings: Vec::new(),
        waits: Vec::new(),
        resources: Vec::new(),
        pressure: None,
        deadlocks: None,
        evictions_before: None,
        sizes_before: None,
        scan_request: None,
        notes: Vec::new(),
        sources: Vec::new(),
        closed: Vec::new(),
    }
}

fn assemble(fields: SnapshotBaseFields) -> SnapshotBase {
    SnapshotBase::assemble(fields, Coverage::default()).unwrap()
}

fn outcome(name: &str, state: SourceState, reason: Option<&str>) -> SourceOutcome {
    SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason: reason.map(LocalizedText::engine) }
}

fn portable_plan() -> PortablePlan {
    PortablePlan {
        engine: profile::ID,
        kind: PlanKind::Estimated,
        statement: Some("SELECT 1".into()),
        total_cost: 1.0,
        root: PlanNode {
            id: 0,
            names: PlanNodeNames::default(),
            op: "Scan".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: 1.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Default::default(),
            facts: PlanNodeFacts::default(),
            children: Vec::new(),
        },
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        facts: PlanFacts::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

fn query(id: &str) -> QueryStat {
    QueryStat {
        recompile_on_execution: None,
        text_is_cut: false,
        native_identity: None,
        native_plan_identity: None,
        statement: None,
        requests: None,
        resolved_write_target: None,
        id: id.into(),
        query_hash: None,
        text: "SELECT 1".into(),
        parameters: None,
        object_name: None,
        executions: 100.0,
        total_time_ms: 1000.0,
        mean_time_ms: 10.0,
        max_time_ms: None,
        stddev_time_ms: None,
        cpu_time_ms: None,
        rows: None,
        logical_reads: None,
        physical_reads: None,
        temporary_work: None,
        first_seen: None,
        last_seen: None,
        plans: Vec::new(),
        variant_family: None,
        plan: None,
        waits: Vec::new(),
        waits_coverage: None,
        trend: None,
        spread: None,
        costs: None,
        rows_affected: None,
        plan_id: None,
        plan_history: None,
    }
}

fn workload(queries: Vec<QueryStat>) -> Workload {
    Workload {
        population: None,
        population_catalog: None,
        source: "fixture-workload".into(),
        kind: None,
        windowed: false,
        log: None,
        window_start: Some("2026-10-01T12:00:00Z".into()),
        window_end: Some("2026-10-11T12:00:00Z".into()),
        window_hours: Some(240.0),
        total_time_ms: 1000.0,
        total_cpu_ms: None,
        recorded_totals: None,
        contributors: None,
        total_executions: 100.0,
        query_count: queries.len() as f64,
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: Vec::new(),
        counter_set: None,
        eviction_rounds: None,
        source_label: None,
    }
}

fn table(name: &str) -> TableStat {
    TableStat {
        schema: "app".into(),
        name: name.into(),
        rows: Some(1000.0),
        total_bytes: Some(8192.0),
        data_bytes: Some(4096.0),
        index_bytes: Some(4096.0),
        has_primary_key: true,
        is_heap: Some(false),
        seq_scans: Some(1.0),
        seq_rows_read: Some(10.0),
        index_scans: Some(10.0),
        inserts: Some(100.0),
        updates: Some(50.0),
        deletes: Some(5.0),
        dead_rows: Some(20.0),
        modifications_since_analyze: Some(10.0),
        last_vacuum: None,
        last_analyze: None,
        forwarded_records: None,
        xid_age: Some(500.0),
        forwarded_fetches: None,
        storage: Some(TableStorage {
            bloat_bytes: Some(1024.0),
            hot_updates: Some(40.0),
            new_page_updates: None,
            fillfactor: None,
            options: Vec::new(),
            planner_rows: None,
            partition_expiry: None,
        }),
        in_row_bytes: None,
        lob_bytes: Some(0.0),
        overflow_bytes: None,
        partition_of: None,
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
        kind: None,
        definition: None,
    }
}

#[test]
fn snapshot_base_assesses_all_portable_query_measures_from_actual_fields() {
    let engine = profile::engine();
    let access = EngineAccess::admitted(engine);

    let mut q = query("q1");
    q.stddev_time_ms = Some(4.0);
    q.max_time_ms = Some(50.0);
    q.rows = Some(500.0);
    q.plan = Some(portable_plan());
    q.plans = vec![
        PlanVariant {
            native_identity: None,
            id: "p1".into(),
            executions: 25.0,
            total_time_ms: 250.0,
            mean_time_ms: 10.0,
            first_seen: Some("2026-10-01T12:00:00Z".into()),
            last_seen: Some("2026-10-05T12:00:00Z".into()),
            is_forced: Some(false),
            min_time_ms: None,
            max_time_ms: None,
            stddev_time_ms: None,
            compiled: None,
            cpu_time_ms: None,
            logical_reads: None,
            page_server_reads: None,
        },
        PlanVariant {
            native_identity: None,
            id: "p2".into(),
            executions: 30.0,
            total_time_ms: 900.0,
            mean_time_ms: 30.0,
            first_seen: Some("2026-10-06T12:00:00Z".into()),
            last_seen: Some("2026-10-10T12:00:00Z".into()),
            is_forced: Some(false),
            min_time_ms: None,
            max_time_ms: None,
            stddev_time_ms: None,
            compiled: None,
            cpu_time_ms: None,
            logical_reads: None,
            page_server_reads: None,
        },
    ];
    q.costs = Some(QueryCosts {
        failed: Some(2.0),
        plan_ms: Some(15.0),
        jit_ms: Some(5.0),
        log_bytes: Some(4096.0),
        log_share: Some(0.5),
        parallel_workers: Some(ParallelWorkerCounts { requested: Counter::new(4), launched: Counter::new(2) }),
        ..Default::default()
    });
    q.temporary_work = Some(StatementTemporaryWork::SpaceUsage {
        source: "fixture-temp".into(),
        bytes_per_page: 8192,
        usage_pages_total: 12.0,
    });
    q.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
    q.trend = Some(QueryTrend {
        time_ms: vec![Some(10.0), Some(12.0), Some(15.0), Some(20.0)],
        executions: vec![Some(1.0), Some(1.0), Some(1.0), Some(1.0)],
        ..Default::default()
    });

    let mut w = workload(vec![q]);
    w.timeline = Some(Timeline {
        source: TimelineSource::Scans,
        starts: vec![
            "2026-10-07T00:00:00Z".into(),
            "2026-10-08T00:00:00Z".into(),
            "2026-10-09T00:00:00Z".into(),
            "2026-10-10T00:00:00Z".into(),
        ],
        end: "2026-10-11T00:00:00Z".into(),
        time_ms: vec![Some(100.0); 4],
        executions: vec![Some(10.0); 4],
        unknown: None,
    });

    let mut f = fields();
    f.workload = Some(w);
    f.histograms = Some(Vec::new());
    let base = assemble(f);

    for measure in [
        QueryMeasure::Timeline,
        QueryMeasure::PlanVariants,
        QueryMeasure::Variance,
        QueryMeasure::ParameterSpread,
        QueryMeasure::Failures,
        QueryMeasure::Planning,
        QueryMeasure::Jit,
        QueryMeasure::LogBytes,
        QueryMeasure::Rows,
        QueryMeasure::ParallelWorkers,
        QueryMeasure::TemporaryWork,
        QueryMeasure::Waits(WaitClass::Lock),
        QueryMeasure::Plans,
    ] {
        assert!(
            matches!(
                assess_in(&[Requirement::Query(measure)], &base, access),
                CheckEvidence::Queries { ref assessed, reason: None } if assessed == &["q1"]
            ),
            "expected measured query for {measure:?}"
        );
    }
    assert!(matches!(assess_in(&[Requirement::Query(QueryMeasure::Work)], &base, access), CheckEvidence::Available));
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::Histograms)], &base, access),
        CheckEvidence::Available
    ));
    // An uncovered wait class must NOT pass even though Lock is covered.
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::Waits(WaitClass::Io))], &base, access),
        CheckEvidence::Insufficient(_)
    ));
    // Internal retries remain unmeasured unless an engine counts them.
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::InternalRetries)], &base, access),
        CheckEvidence::Insufficient(_)
    ));

    assert!(matches!(
        assess_with(&[Requirement::Query(QueryMeasure::InternalRetries)], &base, access, &with_own::<Retries>(EvidencePolicy::default()), Beside::default()),
        CheckEvidence::Queries { ref assessed, reason: None } if assessed == &["q1"]
    ));

    // An empty query with none of these measurements stays unmeasured.
    let mut bare = fields();
    bare.workload = Some(workload(vec![query("q2")]));
    let bare = assemble(bare);
    for measure in [
        QueryMeasure::PlanVariants,
        QueryMeasure::Variance,
        QueryMeasure::ParameterSpread,
        QueryMeasure::Failures,
        QueryMeasure::Planning,
        QueryMeasure::Jit,
        QueryMeasure::LogBytes,
        QueryMeasure::Rows,
        QueryMeasure::ParallelWorkers,
        QueryMeasure::TemporaryWork,
        QueryMeasure::Waits(WaitClass::Lock),
        QueryMeasure::Plans,
    ] {
        assert!(
            matches!(assess_in(&[Requirement::Query(measure)], &bare, access), CheckEvidence::Insufficient(_)),
            "expected unmeasured query for {measure:?}"
        );
    }
}

#[test]
fn a_query_with_one_plan_in_its_hour_is_judged_by_the_plans_of_the_day() {
    let requirement = [Requirement::Query(QueryMeasure::PlanVariants)];
    let access = EngineAccess::admitted(profile::engine());
    let mut f = fields();
    f.workload = Some(workload(vec![query("q1"), query("q2")]));
    let base = assemble(f);
    let plan = |id: &str, is_forced| PlanVariant {
        native_identity: None,
        id: id.into(),
        executions: 20.0,
        total_time_ms: 200.0,
        mean_time_ms: 10.0,
        first_seen: Some("2026-10-11T08:00:00Z".into()),
        last_seen: Some("2026-10-11T09:00:00Z".into()),
        is_forced,
        min_time_ms: None,
        max_time_ms: None,
        stddev_time_ms: None,
        compiled: None,
        cpu_time_ms: None,
        logical_reads: None,
        page_server_reads: None,
    };
    let assess = |first, second| {
        let day = PlansOfDay::from([("q1".to_owned(), first), ("q2".to_owned(), second)]);
        let beside = Beside { plans_of_day: Some(&day), ..Beside::default() };
        assess_with(&requirement, &base, access, &EngineEvidence::declared(EvidencePolicy::default()), beside)
    };
    let two = |is_forced| vec![plan("fast", Some(false)), plan("slow", is_forced)];
    let known = || two(Some(false));
    let one = || vec![plan("slow", Some(false))];
    let none = "No statement has sufficiently sampled earlier and later plan variants to compare in this window.";
    let forced = "Some statements ran with several plans, but it isn't known whether one of those is forced, so nobody \
                  can say that their plan changed by itself.";
    let judged = |evidence| match evidence {
        CheckEvidence::Queries { assessed, reason } => (assessed, reason.map(|reason| reason.text().to_owned())),
        CheckEvidence::Insufficient(reason) => (vec![], Some(reason.text().to_owned())),
        other => panic!("{other:?}"),
    };
    assert_eq!(judged(assess(known(), known())), (vec!["q1".into(), "q2".into()], None));
    assert_eq!(judged(assess(known(), two(None))), (vec!["q1".into()], Some(forced.into())));
    assert_eq!(judged(assess(two(None), one())), (vec![], Some(forced.into())));
    assert_eq!(judged(assess(one(), one())), (vec![], Some(none.into())));
    assert!(matches!(assess_in(&requirement, &base, access), CheckEvidence::Insufficient(_)));
}

#[test]
fn workload_completeness_and_its_explanation_agree_for_partial_missing_and_empty_sources() {
    for (recorded, reason) in [
        (None, None),
        (Some(outcome(sources::WORKLOAD, SourceState::Collected, None)), None),
        (Some(outcome(sources::WORKLOAD, SourceState::Empty, None)), None),
        (Some(outcome(sources::WORKLOAD, SourceState::NotApplicable, None)), None),
        (Some(outcome(sources::QUERY_COSTS, SourceState::Partial, Some("missing details"))), None),
        (Some(outcome(sources::WORKLOAD, SourceState::Partial, Some("partial counters"))), Some("partial counters")),
        (Some(outcome(sources::WORKLOAD, SourceState::Partial, None)), Some("workload was only partly collected.")),
        (Some(outcome(sources::WORKLOAD, SourceState::Unavailable, None)), Some("workload was unavailable.")),
    ] {
        let mut counters = fields();
        counters.workload = Some(workload(vec![query("q1")]));
        counters.sources.extend(recorded);
        let source = assemble(counters);
        let measured = source.workload().unwrap();
        assert_eq!(crate::evidence::complete_workload(measured, source.sources()), reason.is_none());
        assert_eq!(super::workload_absence_problem(&source).as_deref(), reason);
    }
}

#[test]
fn copies_are_never_called_fine_and_the_reason_is_the_gap_of_their_read_when_it_has_one() {
    let judged = |pressure: Option<Pressure>, read: Option<SourceOutcome>| {
        let mut scan = fields();
        scan.pressure = pressure;
        scan.sources.extend(read);
        assess_in(&[Requirement::Replicas], &assemble(scan), EngineAccess::admitted(profile::engine()))
    };
    let generic = t!("evidence.incomplete_coverage");
    for (read, expected) in [
        (None, generic.as_str()),
        (Some(outcome(sources::REPLICATION, SourceState::Collected, None)), generic.as_str()),
        (Some(outcome(sources::REPLICATION, SourceState::Partial, Some("late once"))), "late once"),
        (Some(outcome(sources::REPLICATION, SourceState::Unavailable, Some("refused"))), "refused"),
    ] {
        let CheckEvidence::Insufficient(reason) = judged(Some(Pressure::default()), read) else { panic!("{expected}") };
        assert_eq!(reason.text(), expected);
    }
    assert!(matches!(judged(None, None), CheckEvidence::Unavailable(_)));
}

#[test]
fn a_window_without_statements_keeps_the_empty_window_reason_before_coverage() {
    let mut empty = fields();
    empty.workload = Some(workload(Vec::new()));
    empty.sources.push(outcome(sources::WORKLOAD, SourceState::Partial, Some("partial counters")));
    let source = assemble(empty);
    let access = EngineAccess::admitted(profile::engine());
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::Work)], &source, access),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.no_statements")
    ));
}

#[test]
fn snapshot_base_reports_missing_workload_and_partial_population_catalog() {
    let engine = profile::engine();
    let access = EngineAccess::admitted(engine);

    let mut missing = fields();
    missing.server.missing.push(MissingCapability {
        capability: Capability::StatementStats,
        reason: LocalizedText::engine("Statement history is disabled."),
        fix: Some(LocalizedText::engine("Enable statement history.")),
        action: None,
    });
    let missing_base = assemble(missing);
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::Work)], &missing_base, access),
        CheckEvidence::Unavailable(reason) if reason.text() == "Statement history is disabled."
    ));

    let mut partial = fields();
    let mut w = workload(vec![query("q1")]);
    w.population_catalog = Some(RuntimePopulationCatalog {
        source: "fixture-workload".into(),
        membership: RuntimePopulationMembership::ObservedWindow {
            from: UtcInstant::parse("2026-10-01T12:00:00Z").unwrap(),
            until: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
        },
        partitioned: true,
        requires_selection: false,
        populations: vec![RuntimePopulation {
            identity: NativeIdentity::new("pop-1"),
            label: culprit_model::i18n::Message::from("Observed population"),
        }],
    });
    partial.workload = Some(w);
    let partial_base = assemble(partial);
    assert!(!crate::evidence::complete_workload(partial_base.workload().unwrap(), partial_base.sources()));
    assert!(matches!(
        assess_in(&[Requirement::Query(QueryMeasure::Work)], &partial_base, access),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("pipeline.note.runtime_population_observed")
    ));
}

#[test]
fn queue_evidence_uses_the_measured_count_before_and_after_grading() {
    let owner = EngineAccess::admitted(profile::engine());
    let requirement = [Requirement::CurrentDatabaseQueue("waiting")];
    let assess = |signals| {
        let mut f = fields();
        f.pressure = Some(Pressure { signals, ..Pressure::default() });
        assess_in(&requirement, &assemble(f), owner)
    };
    let mut reading = Signal::new("waiting", "Waiting", 0.0, SignalUnit::Count, SignalScope::Now);
    reading.measurement_scope = Some(MeasurementScope::Database);
    for grade in [SignalStatus::Info, SignalStatus::Good, SignalStatus::Watch] {
        reading.status = grade;
        assert!(matches!(assess(vec![reading.clone()]), CheckEvidence::Available));
    }
    let missing = assemble(fields());
    assert!(matches!(assess_in(&requirement, &missing, owner), CheckEvidence::Unavailable(_)));
    assert!(matches!(assess(Vec::new()), CheckEvidence::Insufficient(_)));
    assert!(matches!(assess(vec![reading.clone(), reading.clone()]), CheckEvidence::Insufficient(_)));
    reading.status = SignalStatus::Good;
    for invalid in [
        Signal { measurement_scope: Some(MeasurementScope::Server), ..reading.clone() },
        Signal { measurement_scope: None, ..reading.clone() },
        Signal { scope: SignalScope::Cumulative, ..reading.clone() },
        Signal { unit: SignalUnit::Milliseconds, ..reading.clone() },
        Signal { value: -1.0, ..reading.clone() },
        Signal { value: 0.5, ..reading.clone() },
    ] {
        assert!(matches!(assess(vec![invalid]), CheckEvidence::Insufficient(_)));
    }
}

/// Such a check says "nothing found" about a server. That needs every number, and an hour of counting.
#[test]
fn numbers_of_a_whole_server_answer_after_an_hour_and_only_if_all_were_measured() {
    let owner = EngineAccess::admitted(profile::engine());
    let requirement = [Requirement::WholeServer(&["open-now", "waited", "peak"])];
    let assess = |signals: &[&Signal]| {
        let signals = signals.iter().map(|signal| (*signal).clone()).collect();
        let pressure = Pressure { signals, ..Pressure::default() };
        assess_in(&requirement, &assemble(SnapshotBaseFields { pressure: Some(pressure), ..fields() }), owner)
    };
    let number = |key, scope| Signal {
        measurement_scope: Some(MeasurementScope::Server),
        ..Signal::new(key, key, 0.0, SignalUnit::Count, scope)
    };
    let open = number("open-now", SignalScope::Now);
    let waited = number("waited", SignalScope::SinceStartup).counted_for(Some(240.0));
    let peak = number("peak", SignalScope::SinceStartup).counted_for(Some(2.0));

    let CheckEvidence::OfWholeServer(text) = assess(&[&open, &waited, &peak]) else { panic!("all were measured") };
    assert_eq!(text.text(), t!("evidence.whole_server", time = format::duration(2.0 * 3_600_000.0)));

    let refused = |signals: &[&Signal], expected: String| {
        let evidence = assess(signals);
        let CheckEvidence::Insufficient(reason) = &evidence else { panic!("{evidence:?}") };
        assert_eq!(reason.text(), expected);
    };
    for one_is_missing in [[&open, &waited], [&open, &peak], [&waited, &peak]] {
        refused(&one_is_missing, t!("evidence.pressure_signal_missing"));
    }
    let uncounted = t!("evidence.whole_server_uncounted");
    for hours in [None, Some(0.0), Some(0.99), Some(-5.0), Some(f64::NAN), Some(f64::INFINITY)] {
        refused(&[&open, &waited, &peak.clone().counted_for(hours)], uncounted.clone());
    }
    assert!(matches!(assess(&[&open, &waited, &peak.clone().counted_for(Some(1.0))]), CheckEvidence::OfWholeServer(_)));
    for value in [-1.0, f64::NAN, f64::INFINITY] {
        refused(&[&open, &Signal { value, ..waited.clone() }, &peak], uncounted.clone());
        refused(&[&Signal { value, ..open.clone() }, &waited, &peak], uncounted.clone());
    }
    let of_a_database = Signal { measurement_scope: Some(MeasurementScope::Database), ..waited.clone() };
    refused(&[&open, &of_a_database, &peak], uncounted.clone());

    // How many are open now says nothing about the time before.
    let only_now = assemble(SnapshotBaseFields {
        pressure: Some(Pressure { signals: vec![open], ..Pressure::default() }),
        ..fields()
    });
    let evidence = assess_in(&[Requirement::WholeServer(&["open-now"])], &only_now, owner);
    assert!(matches!(evidence, CheckEvidence::Insufficient(reason) if reason.text() == uncounted));
    assert!(matches!(assess_in(&requirement, &assemble(fields()), owner), CheckEvidence::Unavailable(_)));

    // What else such a check needs still decides.
    let complete = Pressure { signals: vec![waited], ..Pressure::default() };
    let complete = assemble(SnapshotBaseFields { pressure: Some(complete), ..fields() });
    let also = [Requirement::WholeServer(&["waited"]), Requirement::Incomplete("evidence.incomplete_coverage")];
    assert!(matches!(assess_in(&also, &complete, owner), CheckEvidence::Insufficient(_)));
}

/// An empty queue answers for now, and only a dated total for the time before. Open connections answer only where the
/// server also keeps how many there were at most.
#[test]
fn each_engine_shows_in_its_own_way_that_a_request_gets_a_worker_or_a_connection() {
    let owner = EngineAccess::admitted(profile::engine());
    let waited = |since: Option<&str>| Signal {
        counted_from: since.map(|at| culprit_model::CountedFrom {
            at: UtcInstant::parse(at).unwrap(),
            proof: culprit_model::CounterStart::ServerStart,
        }),
        ..Signal::new("waited", "Waited", 0.0, SignalUnit::Milliseconds, SignalScope::Cumulative)
    };
    let signals = vec![
        Signal {
            measurement_scope: Some(MeasurementScope::Database),
            ..Signal::new("waiting", "Waiting", 0.0, SignalUnit::Count, SignalScope::Now)
        },
        waited(Some("2026-10-11T11:00:00Z")),
        Signal::new(signal_id::CONNECTIONS, "Connections", 20.0, SignalUnit::Percent, SignalScope::Now),
        Signal::new(signal_id::MAX_USED_CONNECTIONS, "Most", 40.0, SignalUnit::Percent, SignalScope::SinceStartup)
            .counted_for(Some(240.0)),
    ];
    let scan = |signals| {
        assemble(SnapshotBaseFields { pressure: Some(Pressure { signals, ..Pressure::default() }), ..fields() })
    };
    let assess = |room_for_requests, scan: &_| {
        let engine = EngineEvidence::declared(EvidencePolicy { room_for_requests, ..Default::default() });
        assess_with(&[Requirement::RoomForRequests], scan, owner, &engine, Beside::default())
    };
    let queue = Some(RoomForRequests::Queue { waiting: "waiting", waited: "waited" });
    let now = Some(RoomForRequests::ConnectionsNow { source: "connection-use" });
    let most = Some(RoomForRequests::MostConnections);
    let measured = scan(signals.clone());
    assert!(matches!(assess(queue, &measured), CheckEvidence::Available));
    assert!(matches!(assess(most, &measured), CheckEvidence::OfWholeServer(_)));
    for (room, why) in [(now, t!("evidence.connections_now")), (None, t!("evidence.undeclared"))] {
        assert!(matches!(assess(room, &measured), CheckEvidence::Insufficient(reason) if reason.text() == why));
    }
    for since in [None, Some("2026-10-11T11:00:01Z"), Some("2026-10-11T13:00:00Z")] {
        let undated = scan(vec![signals[0].clone(), waited(since)]);
        let uncounted = t!("evidence.whole_server_uncounted");
        assert!(matches!(assess(queue, &undated), CheckEvidence::Insufficient(reason) if reason.text() == uncounted));
    }
    let unread = scan(Vec::new());
    for room in [queue, most, now] {
        let missing = t!("evidence.pressure_signal_missing");
        assert!(matches!(assess(room, &unread), CheckEvidence::Insufficient(reason) if reason.text() == missing));
        assert!(matches!(assess(room, &assemble(fields())), CheckEvidence::Unavailable(_)));
    }
    // A login that may not count them says which right it lacks, and not only that a number is missing.
    let sources = vec![outcome("connection-use", SourceState::Unavailable, Some("a right"))];
    let refused = assemble(SnapshotBaseFields { pressure: Some(Pressure::default()), sources, ..fields() });
    assert!(matches!(assess(now, &refused), CheckEvidence::Unavailable(reason) if reason.text() == "a right"));
}

#[test]
fn snapshot_base_assesses_tables_statistics_foreign_keys_pressure_settings_deadlocks_and_sources() {
    let engine = profile::engine();
    let access = EngineAccess::admitted(engine);

    let mut f = fields();
    f.tables = vec![TableStat { counted_from: counted_from("2026-10-01T12:00:00Z"), ..table("orders") }];
    f.pressure = Some(Pressure {
        signals: vec![Signal {
            key: "fixture-signal".into(),
            label: "Fixture signal".into(),
            value: 10.0,
            unit: SignalUnit::Milliseconds,
            scope: SignalScope::Now,
            healthy: None,
            status: SignalStatus::Good,
            measurement_scope: None,
            limit: None,
            counted_hours: None,
            counted_from: None,
            label_message: culprit_model::i18n::Message::from("Fixture signal"),
        }],
        files: vec![FileIo {
            name: "data".into(),
            kind: FileKind::Data,
            context: FileIoContext::STORAGE,
            database: None,
            reads: 1_500.0,
            read_ms: Some(1000.0),
            queued_read_ms: None,
            read_bytes: None,
            writes: 500.0,
            write_ms: Some(1000.0),
            queued_write_ms: None,
            write_bytes: None,
            logical_size: None,
            maximum_size: None,
            scope: None,
            stats_reset: None,
            write_operation: None,
        }],
        ..Default::default()
    });
    f.sources = vec![
        outcome(sources::FILE_LATENCY, SourceState::Collected, None),
        outcome(sources::FOREIGN_KEYS, SourceState::Empty, None),
        outcome("custom-source", SourceState::Collected, None),
    ];
    f.settings = vec![Setting {
        name: "fixture_setting".into(),
        value: "on".into(),
        default_value: None,
        scope: "database".into(),
    }];
    f.statistics = vec![StatisticsInfo {
        schema: "app".into(),
        table: "orders".into(),
        name: "st_orders".into(),
        rows: Some(1000.0),
        rows_sampled: Some(1000.0),
        modifications: Some(10.0),
        last_updated: None,
        auto_created: false,
    }];
    f.deadlocks = Some(DeadlockReport { scope: Some(MeasurementScope::Database), ..Default::default() });
    let mut q = query("q1");
    q.requests = Some(RequestEvidence { requests: 10, repeated_requests: 2, most_calls: 4, sample_truncated: false });
    f.workload = Some(workload(vec![q]));
    f.waits = vec![WaitStat {
        wait_type: Some("LOCK".into()),
        category: Some(WaitClass::Lock),
        mechanism: None,
        wait_ms: Some(10.0),
        tasks: Some(1.0),
    }];
    let base = assemble(f);

    for measure in [
        TableMeasure::Heap,
        TableMeasure::DeadRows,
        TableMeasure::Xid,
        TableMeasure::Bloat,
        TableMeasure::HotUpdates,
        TableMeasure::RowSize,
        TableMeasure::Scans,
        TableMeasure::Writes,
        TableMeasure::Changes,
        TableMeasure::Capacity,
    ] {
        assert!(
            matches!(assess_in(&[Requirement::Tables(measure)], &base, access), CheckEvidence::Available),
            "expected available for {measure:?}"
        );
    }
    assert!(matches!(assess_in(&[Requirement::Statistics], &base, access), CheckEvidence::Available));
    assert!(matches!(
        assess_in(&[Requirement::ForeignKeys], &base, access),
        CheckEvidence::NotApplicable(reason) if reason.text() == t!("evidence.no_foreign_keys")
    ));
    assert!(matches!(
        assess_in(
            &[Requirement::Pressure { signal: Some("fixture-signal"), timed_files: true, complete: true }],
            &base,
            access,
        ),
        CheckEvidence::Available
    ));
    assert!(matches!(assess_in(&[Requirement::Settings], &base, access), CheckEvidence::Available));
    assert!(matches!(assess_in(&[Requirement::Deadlocks], &base, access), CheckEvidence::Available));
    // The deadlocks of one database say nothing about the others of its server.
    let server = SharedResourceIdentity {
        engine: access.id(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    };
    let of_server = Beside { whole_server: Some(&server), ..Beside::default() };
    let judge = |base: &SnapshotBase, beside| {
        assess_with(
            &[Requirement::Deadlocks],
            base,
            access,
            &EngineEvidence::declared(EvidencePolicy::default()),
            beside,
        )
    };
    assert!(matches!(judge(&base, of_server), CheckEvidence::Insufficient(_)));
    let mut recorded = fields();
    recorded.deadlocks = Some(DeadlockReport { scope: Some(MeasurementScope::Server), ..Default::default() });
    recorded.sources = vec![outcome(sources::DEADLOCKS, SourceState::Collected, None)];
    let recorded = assemble(recorded);
    assert!(matches!(judge(&recorded, of_server), CheckEvidence::Available));
    assert!(matches!(judge(&recorded, Beside::default()), CheckEvidence::Insufficient(_)));
    assert!(matches!(assess_in(&[Requirement::Source("custom-source")], &base, access), CheckEvidence::Available));
    assert!(matches!(
        assess_in(&[Requirement::Observed(Observation::RequestCounts, &[])], &base, access),
        CheckEvidence::Available
    ));
    assert!(matches!(
        assess_in(&[Requirement::Observed(Observation::SyncStatsWaits, &[])], &base, access),
        CheckEvidence::Available
    ));
    let observation = [Requirement::Additional(&[])];
    assert!(matches!(
        assess_with(
            &observation,
            &base,
            access,
            &EngineEvidence::declared(EvidencePolicy::default()),
            Beside { observed: Some(base.has_settings()), ..Beside::default() }
        ),
        CheckEvidence::Available
    ));
    assert!(matches!(
        assess_with(
            &observation,
            &base,
            access,
            &EngineEvidence::declared(EvidencePolicy::default()),
            Beside { observed: Some(false), ..Beside::default() }
        ),
        CheckEvidence::Insufficient(_)
    ));
    assert!(matches!(assess_in(&observation, &base, access), CheckEvidence::Unavailable(_)));
    assert!(matches!(
        assess_in(&[], &base, access),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.undeclared")
    ));

    // Foreign keys present, on tables of known size -> Available.
    let mut with_fk = fields();
    with_fk.tables = vec![table("orders")];
    with_fk.foreign_keys.push(ForeignKey {
        schema: "app".into(),
        table: "orders".into(),
        name: "fk_orders".into(),
        columns: vec!["customer_id".into()],
        ref_schema: "app".into(),
        ref_table: "customers".into(),
        ref_columns: vec!["id".into()],
        delete_rule: Some("NO ACTION".into()),
    });
    assert!(matches!(
        assess_in(&[Requirement::ForeignKeys], &assemble(with_fk.clone()), access),
        CheckEvidence::Available
    ));
    with_fk.tables[0].rows = None;
    assert!(matches!(
        assess_in(&[Requirement::ForeignKeys], &assemble(with_fk), access),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.tables_unmeasured")
    ));
}

/// Without a value that a check goes by, finding nothing doesn't mean that the problem is gone.
#[test]
fn evidence_without_a_value_the_check_reads_is_not_enough() {
    let access = EngineAccess::admitted(profile::engine());
    let is_enough = |requirement: Requirement<'_>, change: &dyn Fn(&mut SnapshotBaseFields)| {
        let mut f = fields();
        f.tables = vec![table("orders")];
        f.waits = vec![WaitStat {
            wait_type: Some("LOCK".into()),
            category: None,
            mechanism: None,
            wait_ms: Some(0.0),
            tasks: None,
        }];
        change(&mut f);
        matches!(assess_in(&[requirement], &assemble(f), access), CheckEvidence::Available)
    };
    let waits = Requirement::Observed(Observation::SyncStatsWaits, &[]);
    assert!(is_enough(waits, &|_| {}));
    assert!(!is_enough(waits, &|f| f.waits[0].wait_ms = None));

    assert!(is_enough(Requirement::Statistics, &|_| {}));
    assert!(!is_enough(Requirement::Statistics, &|f| f.tables[0].rows = None));
    assert!(!is_enough(Requirement::Statistics, &|f| {
        f.tables[0].modifications_since_analyze = None;
        f.statistics = vec![StatisticsInfo {
            schema: "app".into(),
            table: "orders".into(),
            name: "orders".into(),
            rows: Some(1000.0),
            rows_sampled: None,
            modifications: None,
            last_updated: None,
            auto_created: false,
        }];
    }));

    let row_size = Requirement::Tables(TableMeasure::RowSize);
    let large_values = |f: &mut SnapshotBaseFields| f.tables[0].lob_bytes = Some(1.0);
    assert!(is_enough(row_size, &large_values));
    assert!(!is_enough(row_size, &|f| {
        large_values(f);
        f.tables[0].data_bytes = None;
    }));
}

/// The dead rows were counted by another read, so a check still runs on them. Bloat comes from the failed read itself.
#[test]
fn a_failed_storage_read_leaves_the_counted_dead_rows_to_judge() {
    let access = EngineAccess::admitted(profile::engine());
    let mut f = fields();
    f.tables = vec![TableStat { storage: None, ..table("orders") }];
    f.sources = vec![outcome(sources::TABLE_STORAGE, SourceState::Unavailable, Some("permission denied"))];
    let base = assemble(f);
    let assess = |measure| assess_in(&[Requirement::Tables(measure)], &base, access);
    assert!(matches!(assess(TableMeasure::DeadRows), CheckEvidence::Insufficient(_)));
    assert!(matches!(assess(TableMeasure::Bloat), CheckEvidence::Unavailable(_)));
}

/// Rows read and written are judged by the day, so a count with no usable period measures nothing.
fn counted_from(at: &str) -> Option<culprit_model::CountedFrom> {
    let at = culprit_model::UtcInstant::parse(at).unwrap();
    Some(culprit_model::CountedFrom { at, proof: culprit_model::CounterStart::StatisticsReset })
}

/// Between 5 and 100 million rows a day, only the time of the statements says whether an index is worth it.
#[test]
fn a_table_that_is_read_in_full_stays_open_until_the_time_of_its_statements_is_known() {
    let access = EngineAccess::admitted(profile::engine());
    let assess = |tables: &[(&str, f64)], hours: Option<Option<f64>>| {
        let read = |(name, million_rows): &(&str, f64)| TableStat {
            rows: Some(100_000.0),
            seq_scans: Some(million_rows * 100.0),
            seq_rows_read: Some(million_rows * 1e7),
            counted_from: counted_from("2026-10-01T12:00:00Z"),
            ..table(name)
        };
        let mut f = fields();
        f.tables = tables.iter().map(read).collect();
        f.workload = hours.map(|window_hours| Workload { window_hours, ..workload(vec![query("q1")]) });
        assess_in(&[Requirement::TimeOfFullReads], &assemble(f), access)
    };
    let tables = [("rarely", 4.9), ("sometimes", 20.0), ("often", 100.0)];
    assert!(matches!(assess(&tables, Some(Some(24.0))), CheckEvidence::Available));
    for unknown in [None, Some(None)] {
        let CheckEvidence::AllBut { findings, reason } = assess(&tables, unknown) else { panic!("{unknown:?}") };
        assert_eq!(findings.iter().map(ToString::to_string).collect::<Vec<_>>(), ["scan-heavy:app.sometimes"]);
        assert_eq!(reason.text(), t!("evidence.full_reads_untimed"));
        assert!(matches!(assess(&tables[1..2], unknown), CheckEvidence::Insufficient(_)), "there is no other table");
        assert!(matches!(assess(&[tables[0], tables[2]], unknown), CheckEvidence::Available), "it doesn't matter");
    }
}

#[test]
fn a_daily_number_of_a_table_needs_the_time_that_its_counters_ran() {
    let access = EngineAccess::admitted(profile::engine());
    let assess = |measure, counted_minutes: &[Option<i64>]| {
        let mut f = fields();
        let taken = f.taken_at.millis();
        let from = |minutes: i64| culprit_model::CountedFrom {
            at: culprit_model::UtcInstant::from_millis(taken - minutes * 60_000).unwrap(),
            proof: culprit_model::CounterStart::StatisticsReset,
        };
        let dated = |minutes: &Option<i64>| TableStat { counted_from: minutes.map(from), ..table("orders") };
        f.tables = counted_minutes.iter().map(dated).collect();
        assess_in(&[Requirement::Tables(measure)], &assemble(f), access)
    };
    let enough: [&[Option<i64>]; 2] = [&[Some(60)], &[Some(48 * 60), Some(60)]];
    let unknown: [&[Option<i64>]; 5] = [&[None], &[Some(30)], &[Some(0)], &[Some(-180)], &[Some(48 * 60), None]];
    for measure in [TableMeasure::Scans, TableMeasure::Writes] {
        for counted in enough {
            let assessed = assess(measure, counted);
            assert!(matches!(assessed, CheckEvidence::Available), "{measure:?} {counted:?}");
        }
        for counted in unknown {
            let assessed = assess(measure, counted);
            assert!(
                matches!(&assessed, CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.tables_undated")),
                "{measure:?} {counted:?}"
            );
        }
    }
}

#[test]
fn round_trips_need_a_period_and_the_rows_of_every_statement_that_ran() {
    let access = EngineAccess::admitted(profile::engine());
    let assess = |window_hours: Option<f64>, second: QueryStat| {
        let mut f = fields();
        let mut first = query("q1");
        first.rows = Some(100.0);
        f.workload = Some(Workload { window_hours, ..workload(vec![first, second]) });
        assess_in(&[Requirement::Query(QueryMeasure::RoundTrips)], &assemble(f), access)
    };
    let counted = || QueryStat { rows: Some(0.0), ..query("q2") };
    assert!(matches!(assess(Some(240.0), counted()), CheckEvidence::Available));
    assert!(matches!(assess(Some(240.0), QueryStat { executions: 0.0, ..query("q2") }), CheckEvidence::Available));
    assert!(matches!(
        assess(Some(240.0), query("q2")),
        CheckEvidence::Queries { assessed, reason: Some(_) } if assessed == ["q1"]
    ));
    for hours in [None, Some(0.0)] {
        assert!(matches!(assess(hours, counted()), CheckEvidence::Insufficient(_)), "{hours:?}");
    }
}

#[test]
fn log_volume_needs_its_period_its_share_and_its_rows() {
    let measured = |window_hours, log_bytes, log_share, rows| {
        let costs = QueryCosts { log_bytes: Some(log_bytes), log_share, ..Default::default() };
        let mut f = fields();
        f.workload =
            Some(Workload { window_hours, ..workload(vec![QueryStat { costs: Some(costs), rows, ..query("q1") }]) });
        let requirement = [Requirement::Query(QueryMeasure::LogBytes)];
        let assessed = assess_in(&requirement, &assemble(f), EngineAccess::admitted(profile::engine()));
        matches!(assessed, CheckEvidence::Queries { reason: None, .. })
    };
    let rows = Some(100.0);
    assert!(measured(Some(240.0), 1e9, Some(0.5), rows));
    assert!(!measured(None, 1e9, Some(0.5), rows));
    assert!(!measured(Some(240.0), 1e9, None, rows));
    assert!(!measured(Some(240.0), 1e9, Some(0.5), None));
    assert!(measured(Some(240.0), 0.0, None, None), "a statement that wrote no log has nothing else to know");
}

/// The plan cache's totals are a read of their own. Without them nobody knows how full of single-use plans it is, but
/// the statements were judged.
#[test]
fn the_plan_cache_is_judged_only_when_its_totals_were_read() {
    let judged = |own_answers, state: Option<SourceState>| {
        let engine = EngineEvidence::declared(EvidencePolicy { own_answers, ..Default::default() });
        let mut f = fields();
        f.workload = Some(workload(vec![query("q1")]));
        f.sources.push(outcome(sources::QUERY_FAMILIES, SourceState::Empty, None));
        f.sources.extend(state.map(|state| outcome("cache totals", state, None)));
        let requirement = [Requirement::Query(QueryMeasure::FamiliesOrPlanCache)];
        let access = EngineAccess::admitted(profile::engine());
        match assess_with(&requirement, &assemble(f), access, &engine, Beside::default()) {
            CheckEvidence::Queries { reason: None, .. } => true,
            CheckEvidence::AllBut { findings, .. } => {
                assert_eq!(findings, ["query-family:plan-cache"]);
                false
            }
            other => panic!("{other:?}"),
        }
    };
    let cache: &[_] = &[(OwnAnswer::PlanCache, "cache totals")];
    assert!(judged(cache, Some(SourceState::NotApplicable)));
    assert!(!judged(cache, Some(SourceState::Unavailable)));
    assert!(!judged(cache, Some(SourceState::Collected)), "this scan holds no totals");
    assert!(!judged(cache, None));
    assert!(judged(&[], None), "an engine without a plan cache has nothing else to read");
}

/// A check that never compares these plans must not say that it looked.
#[test]
fn plans_are_compared_only_when_both_ran_often_enough() {
    let compared = |runs: f64, second: f64| {
        let plan = |id: &str, executions: f64| -> PlanVariant {
            serde_json::from_value(serde_json::json!({
                "id": id, "executions": executions, "total_time_ms": executions, "mean_time_ms": 1.0
            }))
            .unwrap()
        };
        let mut f = fields();
        let plans = vec![plan("p1", runs - second), plan("p2", second)];
        f.workload = Some(workload(vec![QueryStat { executions: runs, plans, ..query("q1") }]));
        let requirement = [Requirement::Query(QueryMeasure::ParameterSpread)];
        let access = EngineAccess::admitted(profile::engine());
        matches!(assess_in(&requirement, &assemble(f), access), CheckEvidence::Queries { .. })
    };
    assert!(compared(50.0, 10.0));
    assert!(!compared(49.0, 10.0));
    assert!(!compared(50.0, 9.0));
    assert!(!compared(10_000.0, 99.0));
}

/// Counters that contradict each other say nothing about any plan of the statement.
#[test]
fn plans_with_impossible_counters_are_not_compared() {
    let compared = |change: &dyn Fn(&mut QueryStat)| {
        let plan = |id: &str| -> PlanVariant {
            serde_json::from_value(serde_json::json!({
                "id": id, "executions": 50.0, "total_time_ms": 500.0, "mean_time_ms": 10.0
            }))
            .unwrap()
        };
        let mut query = QueryStat { plans: vec![plan("p1"), plan("p2")], ..query("q1") };
        change(&mut query);
        comparable_plans(&query).len()
    };
    assert_eq!(compared(&|_| {}), 2);
    assert_eq!(compared(&|q| q.plans[1].executions = 100.0), 2, "one plan can hold every run");
    type Case = (&'static str, fn(&mut QueryStat));
    let impossible: [Case; 9] = [
        ("a plan without an id", |q| q.plans[1].id = "".into()),
        ("two plans with one id", |q| q.plans[1].id = "p1".into()),
        ("more runs than the statement", |q| q.plans[1].executions = 101.0),
        ("negative time of a plan", |q| q.plans[1].total_time_ms = -1.0),
        ("endless time of a plan", |q| q.plans[1].mean_time_ms = f64::INFINITY),
        ("negative time", |q| q.total_time_ms = -1.0),
        ("endless time", |q| q.total_time_ms = f64::INFINITY),
        ("no number of runs", |q| q.executions = f64::NAN),
        ("endless runs", |q| q.executions = f64::INFINITY),
    ];
    for (what, change) in impossible {
        assert_eq!(compared(&change), 0, "{what}");
    }
}

#[test]
fn a_spread_needs_both_of_its_values_and_enough_runs() {
    assert!(variance_is_measured(Some(1.0), Some(2.0), 50.0));
    assert!(!variance_is_measured(None, Some(2.0), 50.0));
    assert!(!variance_is_measured(Some(1.0), None, 50.0));
    assert!(!variance_is_measured(Some(1.0), Some(2.0), 49.0));

    let measured = |samples: u64, change: &dyn Fn(&mut RuntimeDistribution)| {
        let mut distribution = RuntimeDistribution {
            source: "fixture".into(),
            origin: RuntimeDistributionOrigin::CapturedRuns,
            population: DistributionPopulation::CapturedSamples { sample_count: Counter::new(samples) },
            p50: Some(RuntimeQuantile::sample(1.0)),
            p95: None,
            p99: Some(RuntimeQuantile::sample(10.0)),
            histogram: Vec::new(),
            issue: None,
        };
        change(&mut distribution);
        parameter_spread_is_measured(Some(&Spread { distributions: vec![distribution], ..Default::default() }))
    };
    assert!(measured(50, &|_| {}));
    assert!(!measured(49, &|_| {}));
    assert!(!measured(50, &|d| d.issue = Some(RuntimeDistributionIssue::InconsistentPopulation)));
    assert!(!measured(50, &|d| d.p50 = None));
    assert!(!measured(50, &|d| d.p99 = None));
    assert!(!parameter_spread_is_measured(None));
}

#[test]
fn a_timeline_of_kept_runs_shows_no_step() {
    let timeline = |source, buckets: usize| Timeline {
        source,
        starts: (0..buckets).map(|hour| format!("2026-10-07T0{hour}:00:00Z")).collect(),
        end: "2026-10-08T00:00:00Z".into(),
        time_ms: vec![Some(1.0); buckets],
        executions: vec![Some(1.0); buckets],
        unknown: None,
    };
    let problem = |source, buckets| timeline_problem(Some(&timeline(source, buckets)));
    for source in [TimelineSource::IntervalHistory, TimelineSource::Scans, TimelineSource::NativeIntervals] {
        assert_eq!(problem(source, 4), None);
        assert_eq!(problem(source, 3), Some(message!("evidence.timeline_short")));
    }
    for source in [TimelineSource::SlowLog, TimelineSource::TerminalQueryLog] {
        assert_eq!(problem(source, 4), Some(message!("evidence.timeline_of_kept_runs")));
    }
    assert_eq!(timeline_problem(None), Some(message!("evidence.timeline_short")));
}

#[test]
fn a_run_that_failed_and_one_that_was_cancelled_are_known_apart() {
    let measured = |counts_cancelled_runs, failed, aborted| {
        let engine = EngineEvidence::declared(EvidencePolicy { counts_cancelled_runs, ..Default::default() });
        let costs = QueryCosts { failed, aborted, ..Default::default() };
        let mut f = fields();
        f.workload = Some(workload(vec![QueryStat { costs: Some(costs), ..query("q1") }]));
        let requirement = [Requirement::Query(QueryMeasure::Failures)];
        let access = EngineAccess::admitted(profile::engine());
        matches!(
            assess_with(&requirement, &assemble(f), access, &engine, Beside::default()),
            CheckEvidence::Queries { reason: None, .. }
        )
    };
    let (none, some) = (None, Some(0.0));
    assert!(measured(true, some, some));
    assert!(!measured(true, some, none));
    assert!(!measured(true, none, some));
    assert!(measured(false, some, none), "an engine without the second count has nothing else to know");
}

#[test]
fn filtered_scans_fail_closed_until_a_composition_reads_the_plan_and_its_table_sizes() {
    let access = EngineAccess::admitted(profile::engine());
    let mut f = fields();
    f.tables = vec![table("orders")];
    f.workload = Some(workload(vec![QueryStat { plan: Some(portable_plan()), ..query("q1") }]));
    let base = assemble(f);
    let assess = |measure| assess_in(&[Requirement::Query(measure)], &base, access);
    assert!(matches!(assess(QueryMeasure::Plans), CheckEvidence::Queries { reason: None, .. }));
    assert!(matches!(assess(QueryMeasure::FilteredScans), CheckEvidence::Insufficient(_)));
}

/// A scan that read more than its base can say.
struct ScopedSource(SnapshotBase, Option<PostureSnapshot>);
impl ScanEvidenceSource for ScopedSource {
    type Plan = PortablePlan;
    type Costs = QueryCosts;
    type Variant = PlanVariant;
    type Wait = WaitStat;
    fn sources(&self) -> &[SourceOutcome] {
        self.0.sources()
    }
    fn server(&self) -> &ServerInfo {
        self.0.server()
    }
    fn identity(&self) -> Option<&DatabaseIdentity> {
        self.0.identity()
    }
    fn taken_at(&self) -> &str {
        self.0.taken_at()
    }
    fn workload(&self) -> Option<&Workload<Self::Plan, Self::Costs, Self::Variant, Self::Wait>> {
        self.0.workload()
    }
    fn pressure(&self) -> Option<&Pressure> {
        self.0.pressure()
    }
    fn deadlocks(&self) -> Option<&DeadlockReport> {
        self.0.deadlocks()
    }
    fn has_foreign_keys(&self) -> bool {
        self.0.has_foreign_keys()
    }
    fn unindexed_foreign_keys_are_sized(&self) -> bool {
        self.0.unindexed_foreign_keys_are_sized()
    }
    fn has_settings(&self) -> bool {
        self.0.has_settings()
    }
    fn has_histograms(&self) -> bool {
        self.0.has_histograms()
    }
    fn guesses_are_known(&self, position: usize) -> bool {
        self.0.guesses_are_known(position)
    }
    fn has_waits(&self) -> bool {
        self.0.has_waits()
    }
    fn indexes(&self) -> Vec<&IndexStat> {
        self.0.indexes()
    }
    fn tables_empty(&self) -> bool {
        self.0.tables_empty()
    }
    fn all_tables_measured(&self, m: TableMeasure) -> bool {
        self.0.all_tables_measured(m)
    }
    fn tables(&self) -> Vec<&TableStat> {
        self.0.tables()
    }
    fn index_usage_scope(&self) -> Option<IndexUsageScope> {
        Some(IndexUsageScope::ConnectedMember)
    }
    fn posture(&self) -> Option<&PostureSnapshot> {
        self.1.as_ref()
    }
}

/// A failed read of the earlier scans makes every index look new. What was reported before isn't gone then.
#[test]
fn indexes_that_may_all_be_new_leave_no_history_to_judge() {
    let judged = |indexes: &[(Option<f64>, Option<&str>)]| {
        let scan = indexes.iter().fold(ScanFixture::healthy(), |scan, &(reads, created)| {
            scan.index("orders", "ix_day", &["day"], |index| {
                (index.reads, index.created_at_latest) = (reads, created.map(str::to_owned));
            })
        });
        let scan = scan.admit();
        let assessed = assess_in(
            &[Requirement::IndexHistory],
            &ScopedSource(scan.base().clone(), None),
            EngineAccess::admitted(scan.engine()),
        );
        match assessed {
            CheckEvidence::Available => true,
            CheckEvidence::Insufficient(reason) => {
                assert_eq!(reason.text(), t!("evidence.index_usage_new"));
                false
            }
            other => panic!("{other:?}"),
        }
    };
    let (new, old) = (Some(ScanFixture::TAKEN_AT), Some("2026-10-04T12:00:00Z"));
    assert!(!judged(&[(Some(0.0), new), (Some(5.0), new)]));
    assert!(judged(&[(Some(0.0), new), (Some(5.0), old)]), "a week old");
    assert!(judged(&[(Some(0.0), new), (Some(5.0), None)]), "nothing says that it is new");
    assert!(!judged(&[(Some(0.0), new), (None, old)]), "its reads weren't counted");
    assert!(judged(&[]), "there is nothing to judge");
}

/// A page of the collector had no room for the second one, or one node of the cluster didn't count it.
#[test]
fn an_index_that_was_counted_only_since_now_is_left_open() {
    let of = |reads| {
        let scan = ScanFixture::healthy()
            .index("orders", "ix_day", &["day"], |index| {
                (index.reads, index.counters_since) = (Some(5.0), Some("2026-01-01T00:00:00Z".into()));
            })
            .index("items", "ix_day", &["day"], |index| {
                (index.reads, index.counters_since) = (reads, Some(ScanFixture::TAKEN_AT.into()));
            });
        let scan = scan.admit();
        let source = ScopedSource(scan.base().clone(), None);
        assess_in(&[Requirement::IndexHistory], &source, EngineAccess::admitted(scan.engine()))
    };
    for reads in [Some(5.0), None] {
        let CheckEvidence::AllBut { findings, .. } = of(reads) else { panic!("the first one is known") };
        let open: Vec<_> = findings.iter().map(ToString::to_string).collect();
        assert_eq!(open, ["overlapping-index:app.items.ix_day", "unused-index:app.items"]);
    }
}

/// A collector adds up the days over the restarts of a server. An index that somebody read needs none.
#[test]
fn an_index_without_a_counted_week_leaves_only_its_own_table_open() {
    let judged = |indexes: &[(&str, Option<f64>, Option<f64>)]| {
        let scan = indexes.iter().fold(ScanFixture::healthy(), |scan, &(table, reads, days)| {
            scan.index(table, "ix_day", &["day"], |index| {
                (index.reads, index.unread_days, index.size_bytes) = (reads, days, Some(1.0e6));
                index.created_at_latest = Some(ScanFixture::TAKEN_AT.into());
            })
        });
        let scan = scan.admit();
        let source = ScopedSource(scan.base().clone(), None);
        assess_in(&[Requirement::UnreadIndexes], &source, EngineAccess::admitted(scan.engine()))
    };
    let (week, short, read) = (Some(7.0), Some(6.9), Some(5.0));
    let nobody = Some(0.0);
    let waits_for_a_week = |assessed: CheckEvidence| match assessed {
        CheckEvidence::Insufficient(reason) => assert_eq!(reason.text(), t!("evidence.index_usage_week")),
        other => panic!("{other:?}"),
    };
    assert!(matches!(judged(&[("orders", nobody, week), ("items", read, None)]), CheckEvidence::Available));
    assert!(matches!(judged(&[("orders", read, None)]), CheckEvidence::Available), "nothing is unread");
    waits_for_a_week(judged(&[("orders", nobody, short), ("items", read, None)]));
    let CheckEvidence::AllBut { findings, reason } = judged(&[("orders", nobody, week), ("items", nobody, short)])
    else {
        panic!("one of them is known")
    };
    assert_eq!(reason.text(), t!("evidence.index_usage_week"));
    assert_eq!(findings.iter().map(ToString::to_string).collect::<Vec<_>>(), ["unused-index:app.items"]);
    // Without a collector, the counters and the age of the index decide as before.
    assert!(matches!(judged(&[("orders", nobody, None)]), CheckEvidence::Insufficient(_)), "it may be new");
}

/// A small index isn't reported. Without its size, nobody knows whether it's one.
#[test]
fn an_unread_index_without_a_size_leaves_its_table_open() {
    let judged_after = |indexes: &[(&str, f64, Option<f64>, f64)]| {
        let scan = indexes.iter().fold(ScanFixture::healthy(), |scan, &(table, reads, size, days)| {
            scan.index(table, "ix_day", &["day"], |index| {
                (index.reads, index.unread_days, index.size_bytes) = (Some(reads), Some(days), size);
            })
        });
        let scan = scan.admit();
        let source = ScopedSource(scan.base().clone(), None);
        let requires = [Requirement::UnreadIndexes, Requirement::UnreadIndexSizes];
        assess_in(&requires, &source, EngineAccess::admitted(scan.engine()))
    };
    let judged = |indexes: &[(&str, f64, Option<f64>)]| {
        judged_after(&indexes.iter().map(|&(table, reads, size)| (table, reads, size, 30.0)).collect::<Vec<_>>())
    };
    let (large, small) = (Some(1.0e6), Some(1.0e3));
    assert!(matches!(judged(&[("orders", 0.0, large), ("items", 0.0, small)]), CheckEvidence::Available));
    assert!(matches!(judged(&[("orders", 5.0, None)]), CheckEvidence::Available), "somebody reads it");
    let CheckEvidence::Insufficient(reason) = judged(&[("orders", 0.0, None), ("items", 5.0, large)]) else {
        panic!("nothing is known about the only one that nobody read")
    };
    assert_eq!(reason.text(), t!("evidence.index_sizes"));
    let CheckEvidence::AllBut { findings, reason } = judged(&[("orders", 0.0, large), ("items", 0.0, None)]) else {
        panic!("one of them is known")
    };
    assert_eq!(reason.text(), t!("evidence.index_sizes"));
    assert_eq!(findings.iter().map(ToString::to_string).collect::<Vec<_>>(), ["unused-index:app.items"]);

    // One is too new to say, and one has no size. That says nothing about the third.
    let each = [("orders", 0.0, large, 6.0), ("items", 0.0, None, 30.0), ("events", 0.0, large, 30.0)];
    let CheckEvidence::AllBut { findings, reason } = judged_after(&each) else { panic!("the third one is known") };
    let open: Vec<_> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(open, ["unused-index:app.items", "unused-index:app.orders"]);
    assert_eq!(reason.text(), [t!("evidence.index_usage_week"), t!("evidence.index_sizes")].join(" "));
}

fn posture_answers(measure: PostureMeasure, posture: PostureSnapshot) -> bool {
    let scan = ScopedSource(assemble(fields()), Some(posture));
    let access = EngineAccess::admitted(profile::engine());
    matches!(assess_in(&[Requirement::Posture(measure)], &scan, access), CheckEvidence::Available)
}

/// The check judges the oldest backup it knows of, whichever of the three facts says so.
#[test]
fn any_fact_about_backups_is_enough_to_judge_them() {
    let judged = |posture| posture_answers(PostureMeasure::BackupRetention, posture);
    let nothing = PostureSnapshot::default;
    assert!(judged(PostureSnapshot { backup_retention_days: Some(7), ..nothing() }));
    assert!(judged(PostureSnapshot { last_full_backup_days: Some(1.0), ..nothing() }));
    assert!(judged(PostureSnapshot { days_without_full_backup: Some(1.0), ..nothing() }));
    assert!(!judged(PostureSnapshot { last_integrity_check_days: Some(1.0), ..nothing() }));
}

/// A recorded check has an age. Without one, the age of the database is all there is, and it is enough. A server that
/// checks each page as it reads it has no record at all.
#[test]
fn any_fact_about_integrity_checks_is_enough_to_judge_them() {
    let judged = |posture| posture_answers(PostureMeasure::IntegrityCheck, posture);
    let nothing = PostureSnapshot::default;
    assert!(judged(PostureSnapshot { last_integrity_check_days: Some(1.0), ..nothing() }));
    assert!(judged(PostureSnapshot { days_without_integrity_check: Some(400.0), ..nothing() }));
    assert!(judged(PostureSnapshot { page_checksums: Some(true), ..nothing() }));
    assert!(!judged(PostureSnapshot { last_full_backup_days: Some(1.0), ..nothing() }));
}

/// A login that can't see the audits of its server gets the reader's own reason, with the right it lacks. The other
/// facts of the same scan don't hide it.
#[test]
fn an_unseen_audit_trail_says_why() {
    let judged = |auditing_enabled| {
        let mut fields = fields();
        let hidden = outcome(culprit_model::posture::AUDIT_TRAIL_SOURCE, SourceState::Unavailable, Some("a right"));
        fields.sources.push(hidden);
        let posture = PostureSnapshot { unencrypted_sessions: Some(0), auditing_enabled, ..Default::default() };
        let scan = ScopedSource(assemble(fields), Some(posture));
        let access = EngineAccess::admitted(profile::engine());
        assess_in(&[Requirement::Posture(PostureMeasure::Auditing)], &scan, access)
    };
    assert!(matches!(judged(None), CheckEvidence::Unavailable(reason) if reason.text() == "a right"));
    // The control plane of a cloud knows it without the login.
    assert!(matches!(judged(Some(false)), CheckEvidence::Available));
}

/// A saved list that was cut is no answer, and nobody may read from it that the question was never asked.
#[test]
fn a_list_that_could_not_answer_a_posture_question_says_why() {
    const BACKUPS: &str = "backups";
    const CUT: &str = "only the newest ones";
    let own_answers = &[(OwnAnswer::Posture(PostureMeasure::BackupRetention), BACKUPS)];
    let policy = EvidencePolicy { own_answers, ..Default::default() };
    let judged = |measure, state, last_full_backup_days| {
        let mut fields = fields();
        // What a saved capture says of everything that it didn't bring.
        fields.sources.push(outcome(POSTURE_SOURCE, SourceState::Unavailable, Some("not in this capture")));
        fields.sources.push(outcome(BACKUPS, state, Some(CUT)));
        let posture = PostureSnapshot { last_full_backup_days, ..Default::default() };
        let scan = ScopedSource(assemble(fields), Some(posture));
        let access = EngineAccess::admitted(profile::engine());
        let own = EngineEvidence::declared(policy);
        match assess_with(&[Requirement::Posture(measure)], &scan, access, &own, Beside::default()) {
            CheckEvidence::Unavailable(reason) => Some(reason.text().to_owned()),
            CheckEvidence::Available => None,
            other => panic!("{other:?}"),
        }
    };
    let said = |measure, state| judged(measure, state, None).unwrap();
    assert_eq!(said(PostureMeasure::BackupRetention, SourceState::Partial), CUT);
    assert_eq!(said(PostureMeasure::BackupRetention, SourceState::Unavailable), CUT);
    assert_eq!(said(PostureMeasure::BackupRetention, SourceState::Collected), "not in this capture");
    assert_eq!(said(PostureMeasure::IntegrityCheck, SourceState::Partial), "not in this capture", "another question");
}

#[test]
fn engine_contributions_drive_sharding_settings_applicability_and_the_reads_of_each_node() {
    let sharded = profile::sharded_engine();
    let sharded_access = EngineAccess::admitted(sharded);
    let base = assemble(fields());

    // Nobody has read how the rows are spread over the nodes.
    assert_eq!(
        index_catalog_with(&base, sharded_access, &EngineEvidence::declared(EvidencePolicy::default())),
        Some(message!("evidence.incomplete_coverage").into())
    );

    const STORAGE: &[Source] = &[Source {
        name: sources::TABLE_STORAGE,
        reads: culprit_model::catalog_key!("evidence.no_settings"),
        delivers: &[],
        needs: &[],
    }];
    let storage = EvidencePolicy { declared: STORAGE, ..Default::default() };
    let unsharded = with_own::<Unsharded>(storage);
    assert_eq!(
        index_catalog_with(&base, sharded_access, &unsharded),
        Some(LocalizedText::engine("sharding metadata missing"))
    );
    assert_eq!(index_catalog_for_table_with(&base, "app", "other", sharded_access, &unsharded), None);
    assert_eq!(index_catalog_with(&base, sharded_access, &EngineEvidence::declared(storage)), None);

    // Engine-owned settings sources and applicability checks come through EngineEvidence.
    let engine = profile::engine();
    let access = EngineAccess::admitted(engine);
    let mut f = fields();
    f.settings.push(Setting { name: "x".into(), value: "1".into(), default_value: None, scope: "database".into() });
    f.sources.push(outcome("engine-extra-settings", SourceState::Unavailable, Some("extra settings denied")));
    let settings_base = assemble(f);

    let needs = |settings_sources| EvidencePolicy { settings_sources, ..Default::default() };
    let every = with_own::<UnknownRole>(needs(&[("engine-extra-settings", NeededBy::Every)]));
    assert!(matches!(assess_in(&[Requirement::Settings], &settings_base, access), CheckEvidence::Available));
    assert!(matches!(
        assess_with(&[Requirement::Settings], &settings_base, access, &every, Beside::default()),
        CheckEvidence::Insufficient(reason) if reason.text() == "extra settings denied"
    ));
    assert!(matches!(
        assess_in(&[Requirement::ConfigurationApplicability], &settings_base, access),
        CheckEvidence::Available
    ));
    assert!(matches!(
        assess_with(&[Requirement::ConfigurationApplicability], &settings_base, access, &every, Beside::default()),
        CheckEvidence::Insufficient(reason) if reason.text() == "role qualification missing"
    ));

    // A source that one setting needs leaves the others judged.
    let configuration = [Requirement::Settings, Requirement::ConfigurationApplicability];
    let judged = |sources| {
        assess_with(
            &configuration,
            &settings_base,
            access,
            &EngineEvidence::declared(needs(sources)),
            Beside::default(),
        )
    };
    let CheckEvidence::AllBut { findings, reason } =
        judged(&[("engine-extra-settings", NeededBy::Only(&["x"])), ("others", NeededBy::Only(&["y"]))])
    else {
        panic!("only x is in doubt")
    };
    assert_eq!(findings.iter().map(|finding| finding.as_str()).collect::<Vec<_>>(), ["config:x"]);
    assert_eq!(reason.text(), "extra settings denied");
    assert!(matches!(judged(&[("others", NeededBy::Only(&["y"]))]), CheckEvidence::Available));
    assert!(matches!(judged(&[("engine-extra-settings", NeededBy::Every)]), CheckEvidence::Insufficient(_)));

    // A source that the engine has must say what became of it. Another engine's name says nothing.
    let declares = |declared| EngineEvidence::declared(EvidencePolicy { declared, ..Default::default() });
    const TABLES: Source = Source {
        name: "Tables",
        reads: culprit_model::catalog_key!("evidence.no_settings"),
        delivers: &[],
        needs: &[],
    };
    const OTHER: Source = Source { name: "other", ..TABLES };
    let silent = |declared, recorded: bool| {
        let mut f = settings_base.clone().into_fields();
        f.sources.clear();
        if recorded {
            f.sources.push(outcome(sources::TABLES, SourceState::Empty, None));
        }
        assess_with(&[Requirement::Settings], &assemble(f), access, &declares(declared), Beside::default())
    };
    assert!(matches!(
        silent(&[OTHER, TABLES], false),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.source_outcome_missing")
    ));
    assert!(matches!(silent(&[OTHER, TABLES], true), CheckEvidence::Available));
    assert!(matches!(silent(&[OTHER], false), CheckEvidence::Available));
    // Data without a word about its source still counts as seen. A read that failed saw nothing.
    let catalog = |state: Option<SourceState>| {
        let mut f = settings_base.clone().into_fields();
        f.sources = state.into_iter().map(|state| outcome(sources::TABLES, state, Some("denied"))).collect();
        let base = assemble(f);
        let claim = index_catalog_with(&base, access, &declares(&[TABLES])).is_none();
        (assess_with(&[Requirement::IndexCatalog], &base, access, &declares(&[TABLES]), Beside::default()), claim)
    };
    assert!(matches!(catalog(None), (CheckEvidence::Insufficient(_), false)));
    assert!(matches!(catalog(Some(SourceState::Unavailable)), (CheckEvidence::Unavailable(_), false)));
    assert!(matches!(catalog(Some(SourceState::Collected)), (CheckEvidence::Available, true)));

    // IndexHistory fails closed on plain SnapshotBase (nobody says whose reads were counted) and respects per-node reset source.
    assert!(matches!(
        assess_in(&[Requirement::IndexHistory], &base, access),
        CheckEvidence::Insufficient(reason) if reason.text() == t!("evidence.index_usage_scope")
    ));

    let mut pn = fields();
    pn.indexes.push(IndexStat {
        schema: "app".into(),
        table: "orders".into(),
        name: "ix_orders".into(),
        kind: "btree".into(),
        columns: vec!["id".into()],
        include: Vec::new(),
        filter: None,
        is_unique: false,
        is_primary_key: false,
        is_exclusion: false,
        is_clustered: false,
        is_disabled: false,
        state: None,
        maintained: None,
        has_statistics: None,
        size_bytes: Some(8192.0),
        reads: Some(0.0),
        writes: Some(10.0),
        seeks: None,
        scans: None,
        lookups: None,
        last_read: None,
        definition: None,
        created_at_latest: None,
        unread_days: None,
        partition_of: None,
        opclasses: None,
        filter_facts: None,
        missing_parts: None,
        counters_since: Some("2026-10-01T12:00:00Z".into()),
    });
    // Where each node counts for itself, the read of all of them has to succeed.
    let policy = EvidencePolicy { per_node_index_usage_source: Some("cluster-index-usage"), ..Default::default() };
    let own = EngineEvidence::declared(policy);
    for (read, is_known) in [
        (None, true),
        (Some(SourceState::Collected), true),
        (Some(SourceState::Partial), false),
        (Some(SourceState::Unavailable), false),
    ] {
        let mut scan = pn.clone();
        scan.sources.extend(read.map(|state| outcome("cluster-index-usage", state, None)));
        let scoped = ScopedSource(assemble(scan), None);
        let assessed = assess_with(&[Requirement::IndexHistory], &scoped, access, &own, Beside::default());
        assert_eq!(matches!(assessed, CheckEvidence::Available), is_known, "{read:?}: {assessed:?}");
    }
}

/// One question without evidence says so, and the others are still judged.
#[test]
fn a_gap_in_one_question_leaves_the_others_judged() {
    use CheckEvidence::{Available, Insufficient, NotApplicable, Unavailable};
    let because = LocalizedText::engine;
    let of = |questions: Vec<CheckEvidence>| match super::separate(questions.into_iter()) {
        Available => "available".to_owned(),
        Unavailable(reason) => format!("unavailable: {}", reason.text()),
        Insufficient(reason) => format!("partly: {}", reason.text()),
        NotApplicable(reason) => format!("not here: {}", reason.text()),
        other => panic!("{other:?}"),
    };
    assert_eq!(of(vec![Available, Available]), "available");
    assert_eq!(of(vec![Unavailable(because("a")), Available]), "partly: a");
    assert_eq!(of(vec![Available, Insufficient(because("b"))]), "partly: b");
    assert_eq!(of(vec![Insufficient(because("b"))]), "partly: b");
    assert_eq!(of(vec![Unavailable(because("a")), Unavailable(because("b"))]), "unavailable: a");
    assert_eq!(of(vec![NotApplicable(because("n")), Available]), "available");
    assert_eq!(of(vec![NotApplicable(because("n")), Unavailable(because("a"))]), "unavailable: a");
    assert_eq!(of(vec![NotApplicable(because("n")), NotApplicable(because("m"))]), "not here: n");
    let queries = |reason| CheckEvidence::Queries { assessed: Vec::new(), reason };
    assert_eq!(of(vec![queries(None), Available]), "available");
    assert_eq!(of(vec![queries(Some(because("q"))), Unavailable(because("a"))]), "partly: q");
    let all_but = CheckEvidence::AllBut { findings: Vec::new(), reason: because("f") };
    assert_eq!(of(vec![Unavailable(because("a")), all_but]), "partly: a");
}

#[test]
fn a_limit_is_judged_only_after_half_an_hour_with_few_gaps() {
    use culprit_model::{cause::CauseSubject, resources::TimeAtLimit};
    let assess = |limits: Option<&[(f64, f64)]>| {
        let limits = limits.map(|limits| {
            let time = |&(measured_seconds, span_seconds)| TimeAtLimit {
                limit: CauseSubject::Limit { limit: "fixture".into(), of: None },
                span_seconds,
                measured_seconds,
                near_seconds: 0.0,
                reached_seconds: 0.0,
                highest_percent: 10.0,
            };
            limits.iter().map(time).collect()
        });
        let mut scan = fields();
        scan.pressure = Some(Pressure { limits, ..Pressure::default() });
        assess_in(&[Requirement::TimeAtLimits], &assemble(scan), EngineAccess::admitted(profile::engine()))
    };
    for enough in [(1_800.0, 1_800.0), (1_800.0, 2_250.0)] {
        assert!(matches!(assess(Some(&[enough])), CheckEvidence::Available), "{enough:?}");
    }
    for missing in [None, Some(&[][..]), Some(&[(1_799.0, 1_799.0)][..]), Some(&[(1_800.0, 2_251.0)][..])] {
        assert!(matches!(assess(missing), CheckEvidence::Insufficient(_)), "{missing:?}");
    }
    let one_too_short = [(1_800.0, 1_800.0), (600.0, 600.0)];
    assert!(matches!(assess(Some(&one_too_short)), CheckEvidence::Insufficient(_)));
}

#[test]
fn growing_work_is_judged_only_with_a_query_of_each_statement_that_grew() {
    use culprit_model::workload::{
        family::{RecordedWork, StatementId},
        share::{GrowingWork, GrownDay},
    };
    let day = GrownDay {
        until: UtcInstant::parse(ScanFixture::TAKEN_AT).unwrap(),
        read: 24,
        elapsed_ms: 60_000.0,
        week_before_ms: 30_000.0,
    };
    let recorded = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let assess = |growing: Option<Vec<Option<StatementId>>>| {
        let scan = ScanFixture::healthy()
            .query("orders", "SELECT 1", |_| {})
            .recorded_hash("0A", &[("orders", RecordedWork::nothing())])
            .recorded_hash("0B", &[("left-out", RecordedWork::nothing())]);
        let grown = |statement| GrowingWork { statement, days: vec![day.clone(); 3], calls: None };
        let scan = match growing {
            Some(growing) => scan.growing(growing.into_iter().map(grown).collect()),
            None => scan,
        };
        let requires = [Requirement::Query(QueryMeasure::GrowingWork)];
        assess_in(&requires, scan.admit().base(), EngineAccess::admitted(profile::engine()))
    };
    for judged in [vec![], vec![None], vec![Some(recorded("0A")), None]] {
        assert!(matches!(assess(Some(judged.clone())), CheckEvidence::Available), "{judged:?}");
    }
    for open in [None, Some(vec![Some(recorded("0B"))]), Some(vec![Some(recorded("0A")), Some(recorded("0B"))])] {
        assert!(matches!(assess(open.clone()), CheckEvidence::Insufficient(_)), "{open:?}");
    }
}

mod partial_reads;
