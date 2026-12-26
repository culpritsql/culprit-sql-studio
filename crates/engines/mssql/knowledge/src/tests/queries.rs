use std::collections::BTreeMap;

use culprit_check_kit::{
    counter_period::CounterWindow,
    engine_policy::AnalysisPolicies,
    index_findings::write_cost::IndexWriteCost,
    index_remedy::{IndexCatalog, IndexFix, IndexShape},
    statement_handle::{admitted_plans, app_statements},
    test_support::{
        FixtureScan, ScanFixture, assert_reports, findings, findings_prepared, plan_of, run, severity, step,
    },
};
use culprit_model::Counter;
use culprit_model::{
    Fix, MeasurementScope, NativePlanIdentity, NativeQueryIdentity, ResetMarker, ResolvedServer, Severity,
    SnapshotBase, SqlIdent, WorkloadKind,
    catalog::{ForeignKey, IndexStat, MissingIndex},
    finding::{Finding, FixActionKind},
    format,
    plan::{DefinitionPayload, NodeKind, PlanNode},
    resources::{Signal, SignalUnit, signal_id},
    t,
    waits::SignalScope,
    workload::{
        PlanVariant, QueryStat, RuntimePopulationCatalog, RuntimePopulationMembership, StatementOrigin, Workload,
    },
};
use culprit_mssql_portable::plan::MssqlPlanFacts;
use culprit_protocol::{ObservedSample, ObservedSourceId};

use super::healthy;
use crate::{
    config_check::MssqlConfigDiagnosis,
    facts::snapshot::SnapshotSample,
    last_actual_plans::LastActualPlans,
    optimizer_index_check::OptimizerIndexes,
    optimizer_requests::observations::OptimizerInputs,
    pressure_checks::compilations,
    query_store::compilation::{
        MssqlQueryCompilation,
        capture::{CompilationSample, CompilationSnapshot},
    },
    read_sources::query_store::QUERY_COMPILATION,
    workload_advice::{
        ForcedPlan, QueryStoreScope, RecommendedIndex, TuningAdvice, TuningRecommendation,
        plan_regression::PlanRegression, tuning::TuningCheck,
    },
};

/// What Query Store recorded about compiling one statement.
struct Compiled {
    source: ObservedSourceId,
    native: MssqlQueryCompilation,
}

impl SnapshotSample for Compiled {
    type NativeFact = MssqlQueryCompilation;

    fn native_fact(&self) -> Option<&MssqlQueryCompilation> {
        Some(&self.native)
    }

    fn sample_identity(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, "orders", MeasurementScope::Database)
    }

    fn is_valid(&self) -> bool {
        self.native.is_valid()
    }
}

impl CompilationSample for Compiled {
    fn compilation(&self) -> Option<&MssqlQueryCompilation> {
        Some(&self.native)
    }

    fn compilation_mut(&mut self) -> Option<&mut MssqlQueryCompilation> {
        Some(&mut self.native)
    }
}

/// A statement that asks to be recompiled at every run was compiled this often, for `average_ms` each.
fn recompiles(compilations: u64, average_ms: f64) -> Vec<Finding> {
    let fixture = healthy().admit();
    let grammar = fixture.engine().grammar();
    let native = MssqlQueryCompilation {
        identity: NativeQueryIdentity {
            query_id: "42".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), ScanFixture::WINDOW_START.into()),
            ]
            .into(),
        },
        statement: DefinitionPayload::sql_with_grammar("SELECT total FROM app.orders OPTION (RECOMPILE)", grammar),
        origin: StatementOrigin::Application,
        last_compile_at: ScanFixture::TAKEN_AT.into(),
        compilations: Counter::new(compilations),
        average_duration_us: average_ms * 1_000.0,
        timings: Default::default(),
        memory: None,
        seconds_since_first_compile: 864_000,
        reset: ResetMarker::Unknown,
    };
    let source = QUERY_COMPILATION.id;
    let read = CompilationSnapshot {
        source: source.into(),
        context: None,
        observed_from: ScanFixture::TAKEN_AT.into(),
        observed_until: ScanFixture::TAKEN_AT.into(),
        observations: vec![Compiled { source: source.into(), native }],
    };
    let (scan, native) = (fixture.scan(), fixture.native_queries::<MssqlPlanFacts>());
    let statements = app_statements(fixture.base(), &native, fixture.plans(), Some).unwrap();
    let (_, policy) = compilations::bind(fixture.origin(), Some(&read), &scan, &statements);
    findings(&fixture, &policy)
}

/// Requests of this database that waited to compile when the scan ran.
fn waiting_to_compile(requests: f64) -> Vec<Finding> {
    let mut signal = Signal::new(signal_id::COMPILATION_WAITING, "", requests, SignalUnit::Count, SignalScope::Now);
    signal.measurement_scope = Some(MeasurementScope::Database);
    let fixture = healthy().pressure(|pressure| pressure.signals.push(signal)).admit();
    let (scan, native) = (fixture.scan(), fixture.native_queries::<MssqlPlanFacts>());
    let statements = app_statements(fixture.base(), &native, fixture.plans(), Some).unwrap();
    let unread: Option<&CompilationSnapshot<Compiled>> = None;
    let (queue, _) = compilations::bind(fixture.origin(), unread, &scan, &statements);
    findings(&fixture, &queue)
}

/// A catalog of at most one index that a filter on its columns can use, and none that duplicates another.
pub(super) struct OneIndex<'a>(pub(super) &'a FixtureScan);

impl<'a> IndexCatalog<'a> for OneIndex<'a> {
    fn base(&self) -> &'a SnapshotBase {
        self.0.base()
    }

    fn reading(&self) -> CounterWindow {
        CounterWindow::on_scan(&self.0.scan())
    }

    fn all_read_members(&self) -> bool {
        true
    }

    fn covered_drop(&self, _: usize) -> Option<bool> {
        Some(false)
    }

    fn serves_foreign_key(&self, key: &ForeignKey) -> bool {
        self.0.base().indexes_on(&key.schema, &key.table).any(|index| index.columns.starts_with(&key.columns))
    }

    fn scan_rows(&self, _: &PlanNode, schema: &str, table: &str) -> Option<f64> {
        self.0.base().table(schema, table)?.rows
    }

    fn leading_index(&self, _: &str, table: &str, equality: &[String], _: &[String]) -> Option<&'a IndexStat> {
        let holds = |index: &IndexStat| equality.iter().all(|column| index.columns.contains(column));
        self.0.base().fields().indexes.iter().find(|index| index.table == table && holds(index))
    }

    fn serving(&self, _: IndexShape<'_>) -> Option<(&'a IndexStat, Vec<String>)> {
        None
    }

    fn remedy(&self, _: IndexShape<'_>, _: &[&QueryStat], _: &AnalysisPolicies) -> IndexFix {
        let fix = Fix { summary: t!("check.missing_index.fix.key_order"), sql: None, cost: None };
        IndexFix { fix, widens: None, rebuilt_row: None }
    }

    fn remedy_costing(
        &self,
        shape: IndexShape<'_>,
        linked: &[&QueryStat],
        policies: &AnalysisPolicies,
        _: Option<IndexWriteCost>,
    ) -> IndexFix {
        self.remedy(shape, linked, policies)
    }

    /// This catalog counted the writes of a table for one day only.
    fn write_cost(&self, schema: &str, table: &str) -> Option<IndexWriteCost> {
        let row = self.0.base().table(schema, table).filter(|row| row.inserts > Some(0.0))?;
        let window = CounterWindow { days: Some(1.0), ..self.reading() };
        IndexWriteCost::measure(
            schema,
            table,
            window,
            false,
            Some(row),
            std::iter::empty(),
            self.0.base().fields().taken_at.as_str(),
        )
    }
}

/// What the scan says about the plans that Query Store forces and the changes that SQL Server recommends.
fn tuned(
    fixture: &FixtureScan,
    forced_plans: Vec<ForcedPlan>,
    recommendations: Vec<TuningRecommendation>,
) -> Vec<Finding> {
    let advice = TuningAdvice {
        plan_scope: QueryStoreScope::Local,
        automatic_tuning: Vec::new(),
        recommendations,
        forced_plans,
        hints: Vec::new(),
    };
    findings_prepared(fixture, |fixture| {
        let queries = fixture.native_queries::<MssqlPlanFacts>();
        let (catalog, origin) = (Box::new(OneIndex(fixture)), fixture.origin());
        let plans = || admitted_plans(fixture.base(), &queries, fixture.plans());
        let inputs = OptimizerInputs::bind(catalog, origin, None, Some(&advice), plans);
        run(fixture, &TuningCheck::bind(inputs.unwrap()))
    })
}

/// Plan 7 is forced for statement 42, and Query Store couldn't use it this often.
fn plan_forced(fixture: &FixtureScan, failures: f64) -> Vec<Finding> {
    let plan = ForcedPlan {
        query_id: "42".into(),
        plan_id: "7".into(),
        failures,
        last_failure_reason: None,
        last_execution: None,
        forcing: None,
    };
    tuned(fixture, vec![plan], Vec::new())
}

fn forcing_fails(failures: f64) -> Vec<Finding> {
    plan_forced(&healthy().admit(), failures)
}

/// The forced plan reads a million orders to keep `kept` of them, though an index leads with the column it filters on.
fn forced_scan(kept: Option<f64>) -> Vec<Finding> {
    let fixture = healthy()
        .table("orders", |table| table.rows = Some(1_000_000.0))
        .index("orders", "ix_orders_status", &["status"], |_| {})
        .full_scan("42", "orders", "status = 'open'", |query| {
            query.plans = vec![variant("7", query.executions, query.mean_time_ms)];
            query.plan.as_mut().unwrap().root.set_stated_rows(kept);
        })
        .workload(from_query_store);
    plan_forced(&fixture.admit(), 0.0)
}

/// The statements come from the Query Store of this database.
fn from_query_store(workload: &mut Workload) {
    workload.kind = Some(WorkloadKind::IntervalHistory);
    workload.population_catalog = Some(RuntimePopulationCatalog {
        source: "query_store".into(),
        membership: RuntimePopulationMembership::NativeCatalog,
        partitioned: false,
        requires_selection: false,
        populations: Vec::new(),
    });
}

/// Azure SQL recommends this change of an index on `app.orders`, and scores what it would save from 0 to 100.
fn recommended(fixture: ScanFixture, change: &str, name: &str, columns: &[&str], score: f64) -> Vec<Finding> {
    let index = RecommendedIndex {
        schema: "app".into(),
        table: "orders".into(),
        name: Some(name.into()),
        columns: columns.iter().map(|&column| column.into()).collect(),
        include: Vec::new(),
    };
    let recommendation = TuningRecommendation {
        name: "recommendation".into(),
        kind: change.into(),
        state: Some("Active".into()),
        score: Some(score),
        index: Some(index),
        ..Default::default()
    };
    tuned(&fixture.workload(from_query_store).admit(), Vec::new(), vec![recommendation])
}

/// The fix of the only thing a check found.
fn fix(found: Vec<Finding>) -> String {
    assert_eq!(found.len(), 1);
    found.into_iter().next().unwrap().fix.unwrap().summary
}

/// A plan of Query Store that ran all window long.
fn variant(id: &str, executions: f64, mean_time_ms: f64) -> PlanVariant {
    PlanVariant {
        native_identity: None,
        id: id.into(),
        executions,
        total_time_ms: executions * mean_time_ms,
        mean_time_ms,
        first_seen: Some(ScanFixture::WINDOW_START.into()),
        last_seen: Some(ScanFixture::TAKEN_AT.into()),
        is_forced: Some(false),
        min_time_ms: None,
        max_time_ms: None,
        stddev_time_ms: None,
        compiled: None,
        cpu_time_ms: None,
        logical_reads: None,
        page_server_reads: None,
    }
}

/// In ten days, SQL Server's optimizer wanted an index on a table of `rows` this often, to save `percent` of the cost.
fn requested_index(rows: f64, seeks: f64, percent: f64) -> Vec<Finding> {
    requested_beside(healthy(), rows, seeks, percent)
}

/// The same request in a scan that already holds something else about the table.
fn requested_beside(fixture: ScanFixture, rows: f64, seeks: f64, percent: f64) -> Vec<Finding> {
    let fixture = fixture
        .table("orders", |table| table.rows = Some(rows))
        .with(|fields| {
            fields.missing_indexes.push(MissingIndex {
                schema: "app".into(),
                table: "orders".into(),
                equality: vec!["status".into()],
                inequality: Vec::new(),
                include: Vec::new(),
                seeks,
                scans: 0.0,
                avg_query_cost: 10.0,
                avg_impact_pct: percent,
                last_used: Some(ScanFixture::TAKEN_AT.into()),
                query_hashes: Vec::new(),
            });
        })
        .admit();
    findings_prepared(&fixture, |fixture| {
        let queries = fixture.native_queries::<MssqlPlanFacts>();
        let plans = || admitted_plans(fixture.base(), &queries, fixture.plans());
        let inputs = OptimizerInputs::bind(Box::new(OneIndex(fixture)), fixture.origin(), None, None, plans);
        let server = ResolvedServer::open(&fixture.base().fields().server, fixture.engine()).unwrap();
        run(fixture, &OptimizerIndexes::bind(inputs.unwrap(), server, fixture.policies()))
    })
}

/// For the last day, a statement took 10,000 seconds times `slower` with a plan that much slower than the one it
/// replaced, of the database's `total_ms`.
fn replaced_plan(slower: f64, total_ms: f64) -> Vec<Finding> {
    let latest = 10_000.0 * slower;
    let fixture = healthy()
        .query("orders", "SELECT total FROM app.orders WHERE customer_id = @p0", |query| {
            query.executions = 2_000.0;
            query.total_time_ms = 1_000.0 * (10_000.0 + latest);
            let mut fast = variant("fast", 1_000.0, 10_000.0);
            fast.last_seen = Some("2026-10-10T11:00:00Z".into());
            let mut slow = variant("slow", 1_000.0, latest);
            slow.first_seen = Some("2026-10-10T12:00:00Z".into());
            query.plans = vec![fast, slow];
        })
        .workload(|workload| workload.total_time_ms = total_ms)
        .admit();
    findings_prepared(&fixture, |fixture| run(fixture, &PlanRegression::bind(fixture.base(), false)))
}

/// For most of the day, the same statement ran with a faster plan. The scan is about an hour in which it ran this often
/// with the plan that replaced it, for ten seconds each, and that took this part of the time.
fn replaced_before(runs: f64, share: f64) -> Vec<Finding> {
    let numbered = |plan: PlanVariant, number: &str| {
        let query = NativeQueryIdentity { query_id: "42".into(), qualifiers: BTreeMap::new() };
        let identity = NativePlanIdentity { plan_id: number.into(), query, qualifiers: BTreeMap::new() };
        PlanVariant { native_identity: Some(identity), ..plan }
    };
    let fast = PlanVariant { last_seen: Some("2026-10-11T09:00:00Z".into()), ..variant("fast", 1_000.0, 1_000.0) };
    let slow =
        |runs| PlanVariant { first_seen: Some("2026-10-11T09:30:00Z".into()), ..variant("slow", runs, 10_000.0) };
    let fixture = healthy()
        .query("orders", "SELECT total FROM app.orders WHERE customer_id = @p0", |query| {
            query.executions = runs;
            query.total_time_ms = runs * 10_000.0;
            query.plans = if runs > 0.0 { vec![numbered(slow(runs), "47")] } else { vec![] };
        })
        .workload(|workload| workload.total_time_ms = runs.max(100.0) * 10_000.0 / share)
        .admit()
        .with_plans_of_day("orders", vec![numbered(fast, "8"), numbered(slow(runs + 100.0), "47")]);
    findings_prepared(&fixture, |fixture| run(fixture, &PlanRegression::bind(fixture.base(), false)))
}

fn setting_off(queries: bool) -> Vec<Finding> {
    let fixture = healthy().setting("LAST_QUERY_PLAN_STATS", "0");
    let fixture = if queries { fixture.query("orders", "SELECT 1", |_| {}) } else { fixture };
    findings(&fixture.admit(), &LastActualPlans)
}

/// SQL Server's own cost threshold lets small queries run in parallel, where any may.
fn parallel_from(cost: &str, maxdop: &str) -> Vec<Finding> {
    let fixture =
        healthy().setting("cost threshold for parallelism", cost).setting("max degree of parallelism", maxdop);
    findings(&fixture.setting("MAXDOP", "0").admit(), &MssqlConfigDiagnosis)
}

#[test]
fn query_checks_report() {
    assert_reports("compilation-policy:orders", Severity::Low, recompiles(1_000, 1_000.0));
    assert_reports("compile-queue:server", Severity::Low, waiting_to_compile(3.0));
    assert_reports("tuning-advice:forced-failing:42", Severity::Medium, forcing_fails(1_000.0));
    assert_reports("missing-index:app.orders(status)", Severity::Medium, requested_index(1_000_000.0, 100_000.0, 95.0));
    assert_reports("plan-regression:orders", Severity::High, replaced_plan(10.0, 200_000_000.0));
    assert_reports("last-actual-plans:last-query-plan-stats", Severity::Low, setting_off(true));
    assert_reports("config:cost-threshold-for-parallelism", Severity::Low, parallel_from("5", "8"));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn query_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(parallel_from("6", "8")), None);
    assert_eq!(severity(parallel_from("5", "1")), None);

    assert_eq!(severity(recompiles(1, 5_000.0)), None);
    assert_eq!(severity(recompiles(2, 2_499.0)), None);
    assert_eq!(severity(recompiles(2, 2_500.0)), Some(Low));
    assert_eq!(severity(recompiles(100, 499.0)), None);

    assert_eq!(severity(waiting_to_compile(0.0)), None);
    assert_eq!(severity(waiting_to_compile(1.0)), Some(Low));

    assert_eq!(severity(forcing_fails(1.0)), Some(Low));
    assert_eq!(severity(forcing_fails(99.0)), Some(Low));
    assert_eq!(severity(forcing_fails(100.0)), Some(Medium));

    assert_eq!(severity(requested_index(10_000.0, 9.0, 70.0)), None);
    assert_eq!(severity(requested_index(10_000.0, 10.0, 9.9)), None);
    assert_eq!(severity(requested_index(10_000.0, 10.0, 10.0)), Some(Low));
    assert_eq!(severity(requested_index(10_000.0, 9_999.0, 70.0)), Some(Low), "under 1,000 a day");
    assert_eq!(severity(requested_index(10_000.0, 10_000.0, 69.9)), Some(Low));
    assert_eq!(severity(requested_index(10_000.0, 10_000.0, 70.0)), Some(Medium));

    assert_reports("tuning-advice:forced-scan:42", Low, forced_scan(Some(10_000.0)));
    assert_reports("tuning-advice:forced-plans", Low, forced_scan(Some(10_001.0)));
    assert_reports("tuning-advice:forced-plans", Low, forced_scan(None));

    assert_eq!(severity(replaced_plan(1.2, 30_000_000.0)), None, "not much slower");
    assert_eq!(severity(replaced_plan(3.0, 2_000_000_001.0)), None, "it cost under 1% of the time");
    assert_eq!(severity(replaced_plan(3.0, 2_000_000_000.0)), Some(Low));
    assert_eq!(severity(replaced_plan(3.0, 1_000_000_001.0)), Some(Low));
    assert_eq!(severity(replaced_plan(3.0, 1_000_000_000.0)), Some(Medium), "3% of the time");
    assert_eq!(severity(replaced_plan(3.0, 200_000_001.0)), Some(Medium));
    assert_eq!(severity(replaced_plan(3.0, 200_000_000.0)), Some(High), "15% of the time");

    assert_eq!(severity(setting_off(false)), None, "without statements there is nothing to show");
}

#[test]
fn the_plans_of_a_day_are_compared_and_a_share_is_one_of_the_hour() {
    let found = replaced_before(100.0, 0.5);
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(finding.id, "plan-regression:orders");
    let said = "run with plan 8 at 1.0 s on average until";
    assert!(finding.summary.contains(said) && finding.summary.contains("(200 runs)"), "{}", finding.summary);
    let change = finding.facts.plan_change.as_ref().unwrap();
    assert_eq!((change.from.as_str(), change.to.as_str()), ("fast", "slow"));
    let live = "Scan the primary replica now";
    assert!(finding.fix.as_ref().unwrap().sql.is_none() && finding.caveats.iter().any(|said| said.contains(live)));
    // It cost under 1% of this hour.
    assert_eq!(severity(replaced_before(100.0, 0.011)), None);
    assert!(severity(replaced_before(100.0, 0.012)).is_some());
    assert_eq!(severity(replaced_before(0.0, 0.5)), None, "the slower plan didn't run in this hour");
}

#[test]
fn an_index_on_a_small_table_says_what_it_would_add_to_the_writes() {
    let small = |writes| {
        let written = healthy().index("orders", "pk_orders", &["id"], |index| {
            index.is_clustered = true;
            index.writes = Some(writes);
        });
        fix(requested_beside(written, 9_999.0, 10.0, 10.0))
    };
    let (quiet, busy) = (small(0.0), small(5_000.0));
    assert!(quiet.contains("every one of its writes."), "{quiet}");
    assert!(busy.contains("every one of its writes ("), "{busy}");
}

#[test]
fn a_recommended_index_ranks_by_the_score_that_azure_gives_it() {
    let scored = |score| {
        let table = healthy().table("orders", |_| {});
        severity(recommended(table, "CreateIndex", "ix_orders_status", &["status"], score))
    };
    assert_eq!(scored(49.9), Some(Severity::Low));
    assert_eq!(scored(50.0), Some(Severity::Medium));
}

#[test]
fn only_a_key_that_is_a_bit_is_said_to_narrow_little() {
    let advice = |columns: &[(&str, &str, &str)]| {
        let fixture = healthy().table("orders", |_| {}).table("customers", |_| {}).query(
            "42",
            "SELECT total FROM app.orders WHERE status = @p0",
            |_| {},
        );
        let fixture = columns.iter().fold(fixture, |fixture, (table, name, kind)| fixture.column(table, name, kind));
        fix(recommended(fixture, "CreateIndex", "ix_orders_status", &["status"], 5.0))
    };
    let bit = advice(&[("orders", "status", "bit")]);
    assert!(bit.contains("is a bit column"), "{bit}");
    let number = advice(&[("orders", "status", "int"), ("orders", "paid", "bit"), ("customers", "status", "bit")]);
    assert!(number.contains("Nothing to create") && !number.contains("bit column"), "{number}");
}

/// Azure's low score gives way to what the runs of a statement measured.
#[test]
fn a_heavy_statement_that_reads_for_nothing_outweighs_a_low_score() {
    let outweighs = |text: &str, share: f64, rows: f64| {
        let time = 100_000.0;
        let fixture = healthy()
            .table("orders", |table| table.rows = Some(1_000_000.0))
            .query("42", text, |query| {
                (query.executions, query.total_time_ms, query.mean_time_ms) = (100.0, time, time / 100.0);
                (query.rows, query.logical_reads) = (Some(rows * 100.0), Some(100.0 * 100.0));
            })
            .other_work(time / share - time);
        let found = recommended(fixture, "CreateIndex", "ix_orders_status", &["status"], 5.0);
        let fewer = t!("check.tuning_advice.create.verify.fewer_pages", query = "42", pages = format::count(100.0));
        found[0].verify.contains(&fewer)
    };
    let read = "SELECT total FROM app.orders WHERE status = @p0";
    assert!(outweighs(read, 0.05, 0.0));
    assert!(!outweighs(read, 0.049, 0.0));
    assert!(!outweighs(read, 0.05, 1.0));
    assert!(!outweighs("UPDATE app.orders SET total = 0 WHERE status = @p0", 0.05, 0.0));
}

#[test]
fn a_plan_that_seeks_another_index_is_no_reason_to_create_one() {
    let advice = |access| {
        let mut root = step(access, 1.0);
        root.names.index = Some(SqlIdent::new("ix_orders_created").unwrap());
        let plan = plan_of(crate::ID, root, "app", "orders");
        let text = "SELECT total FROM app.orders WHERE status = @p0 AND customer_id = @p1";
        let fixture = healthy()
            .table("orders", |table| table.rows = Some(1_000_000.0))
            .index("orders", "ix_orders_status", &["status"], |_| {})
            .index("orders", "ix_orders_created", &["created_at"], |_| {})
            .query("42", text, |query| {
                (query.rows, query.logical_reads) = (Some(0.0), Some(1_000_000.0));
                query.plan = Some(plan);
            });
        fix(recommended(fixture, "CreateIndex", "ix_orders_status_customer", &["status", "customer_id"], 5.0))
    };
    let (seeks, scans) = (advice(NodeKind::Seek), advice(NodeKind::Scan));
    assert!(seeks.contains("Nothing to create: ix_orders_status already leads with"), "{seeks}");
    assert!(!scans.contains("Nothing to create"), "{scans}");
}

#[test]
fn dropping_an_index_is_an_action_only_where_the_table_was_read() {
    let action = |fixture: ScanFixture| {
        let fixture = fixture.index("orders", "ix_orders_status", &["status"], |_| {});
        let found = recommended(fixture, "DropIndex", "ix_orders_status", &["status"], 50.0);
        assert_eq!(found.len(), 1);
        found[0].facts.fix_kind
    };
    assert_eq!(action(healthy().table("orders", |_| {})), Some(FixActionKind::AlterIndex));
    assert_eq!(action(healthy()), None);
}

/// Azure recommends from what it saw before somebody began to bring the index back.
#[test]
fn an_index_that_may_be_rebuilt_right_now_isnt_one_to_drop() {
    use culprit_model::IndexState::{Disabled, MaybeBuilding};
    let advised = |state| {
        let fixture = healthy().table("orders", |_| {}).index("orders", "ix_orders_status", &["status"], |index| {
            (index.is_disabled, index.state) = (true, Some(state));
        });
        recommended(fixture, "DropIndex", "ix_orders_status", &["status"], 50.0).len()
    };
    assert_eq!([Disabled, MaybeBuilding].map(advised), [1, 0]);
}
