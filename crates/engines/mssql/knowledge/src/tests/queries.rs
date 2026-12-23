use culprit_check_kit::{
    counter_period::CounterWindow,
    engine_policy::AnalysisPolicies,
    index_remedy::{IndexCatalog, IndexFix, IndexShape},
    test_support::{FixtureScan, ScanFixture, assert_reports, findings, findings_prepared, run, severity},
};
use culprit_model::Counter;
use culprit_model::{
    DatabaseIdentity, Fix, MeasurementScope, NativeQueryIdentity, ResetMarker, ResolvedServer, Severity, SnapshotBase,
    WorkloadKind,
    catalog::{IndexStat, MissingIndex},
    finding::Finding,
    plan::{DefinitionPayload, PlanNode},
    resources::{Signal, SignalUnit, signal_id},
    t,
    waits::SignalScope,
    workload::{PlanVariant, QueryStat, RuntimePopulationCatalog, RuntimePopulationMembership, StatementOrigin},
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
        ForcedPlan, QueryStoreScope, TuningAdvice, plan_regression::PlanRegression, tuning::TuningCheck,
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
    let scan = fixture.scan();
    let (_, policy) = compilations::bind(fixture.origin(), Some(&read), &database(), &scan, fixture.plans());
    findings(&fixture, &policy)
}

/// Requests of this database that waited to compile when the scan ran.
fn waiting_to_compile(requests: f64) -> Vec<Finding> {
    let mut signal = Signal::new(signal_id::COMPILATION_WAITING, "", requests, SignalUnit::Count, SignalScope::Now);
    signal.measurement_scope = Some(MeasurementScope::Database);
    let fixture = healthy().pressure(|pressure| pressure.signals.push(signal)).admit();
    let scan = fixture.scan();
    let unread: Option<&CompilationSnapshot<Compiled>> = None;
    let (queue, _) = compilations::bind(fixture.origin(), unread, &database(), &scan, fixture.plans());
    findings(&fixture, &queue)
}

fn database() -> DatabaseIdentity {
    DatabaseIdentity::server(crate::ID, "orders", "fixture.invalid", 1433, None)
}

/// A catalog that offers the only index it has for every filter.
struct OneIndex<'a>(&'a FixtureScan);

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
        None
    }

    fn scan_rows(&self, _: &PlanNode, schema: &str, table: &str) -> Option<f64> {
        self.0.base().table(schema, table)?.rows
    }

    fn leading_index(&self, _: &str, table: &str, _: &[String], _: &[String]) -> Option<&'a IndexStat> {
        self.0.base().fields().indexes.iter().find(|index| index.table == table)
    }

    fn serving(&self, _: IndexShape<'_>) -> Option<(&'a IndexStat, Vec<String>)> {
        None
    }

    fn remedy(&self, _: IndexShape<'_>, _: &[&QueryStat], _: &AnalysisPolicies) -> IndexFix {
        let fix = Fix { summary: t!("check.missing_index.fix.key_order"), sql: None, cost: None };
        IndexFix { fix, widens: None, rebuilt_row: None }
    }

    fn new_index_cost(&self, _: &str, _: &str) -> Option<String> {
        None
    }
}

/// Plan 7 is forced for statement 42, and Query Store couldn't use it this often.
fn plan_forced(fixture: &FixtureScan, failures: f64) -> Vec<Finding> {
    let advice = TuningAdvice {
        plan_scope: QueryStoreScope::Local,
        automatic_tuning: Vec::new(),
        recommendations: Vec::new(),
        forced_plans: vec![ForcedPlan {
            query_id: "42".into(),
            plan_id: "7".into(),
            failures,
            last_failure_reason: None,
            last_execution: None,
            forcing: None,
        }],
        hints: Vec::new(),
    };
    findings_prepared(fixture, |fixture| {
        let queries = fixture.native_queries::<MssqlPlanFacts>();
        let (catalog, origin) = (OneIndex(fixture), fixture.origin());
        let inputs = OptimizerInputs::bind(catalog, origin, None, Some(&advice), &queries, fixture.plans());
        run(fixture, &TuningCheck::bind(inputs.unwrap()))
    })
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
        .workload(|workload| {
            workload.kind = Some(WorkloadKind::IntervalHistory);
            workload.population_catalog = Some(RuntimePopulationCatalog {
                source: "query_store".into(),
                membership: RuntimePopulationMembership::NativeCatalog,
                partitioned: false,
                requires_selection: false,
                populations: Vec::new(),
            });
        });
    plan_forced(&fixture.admit(), 0.0)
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
    let fixture = healthy()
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
        let inputs = OptimizerInputs::bind(OneIndex(fixture), fixture.origin(), None, None, &queries, fixture.plans());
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
    findings_prepared(&fixture, |fixture| run(fixture, &PlanRegression::bind(fixture.base())))
}

fn setting_off(queries: bool) -> Vec<Finding> {
    let fixture = healthy().setting("LAST_QUERY_PLAN_STATS", "0");
    let fixture = if queries { fixture.query("orders", "SELECT 1", |_| {}) } else { fixture };
    findings(&fixture.admit(), &LastActualPlans)
}

/// SQL Server's own cost threshold lets small queries run in parallel, where any may.
fn parallel_from(cost: &str, maxdop: &str) -> Vec<Finding> {
    let fixture =
        healthy().setting("cost threshold for parallelism", cost).setting("max degree of parallelism", maxdop).admit();
    findings(&fixture, &MssqlConfigDiagnosis)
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
