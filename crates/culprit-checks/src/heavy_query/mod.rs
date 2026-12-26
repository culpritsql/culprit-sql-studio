//! Select and explain the statements responsible for a material share of the measured workload.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis,
    SharedCheck, Tense, Verdict, Wording, Words, WorstCases,
    evidence::{
        complete_workload, query_is_history, query_stopped,
        requirements::{QueryMeasure, Requirement},
    },
    lock_advice::LockHolder,
    recorded_waits::{IntervalHistoryPolicy, WaitSource},
    workload_finding::{
        QueryImpact, is_heavy_share, query_impact, rate_per_day_of, reads_for_nothing, runs_of_all, scans_sentence,
        severity_for_statement_share, statement_runs,
    },
};
use culprit_model::{
    CheckPlans, Fix, MetricKey, PlanPolicy, Profile, Result, Severity, Unit, WorkloadKind,
    catalog::IndexStat,
    finding::{
        Actionability, AdviceDisposition, Category, Confidence, FindingFacts, FindingRole, FindingStatement, QueryRef,
        Subject, SubjectKind,
    },
    format,
    i18n::Message,
    key,
    plan::{
        INDEX_KEEPS_AT_MOST, MISESTIMATE_FACTOR, NodeKind, PlanInsight, PlanNode, PortablePlan as Plan,
        PortablePlanRule,
    },
    snapshot::SnapshotBaseFields,
    statement_metrics::{ReadUnit, WriteLog},
    t,
    workload::{QueryStat, ScanSpan, Workload, share::WorkMeasure},
};
use culprit_plans::insights::PlanInput;

mod fix;
mod idle;
mod metrics;
mod rewrite;
mod shape;
mod shared;
mod writes;

pub use fix::{KindAdvice, Remedy, RunsLever, ScanStep, measure_fix, operator_fix, session_fix, write_cost};
pub use idle::{DominantWait, ExaminedWait, Idle, IdleKind, WaitOn, WaitWords, dominant_wait, idle_time};
pub use rewrite::{Narrowing, RewriteCatalog, or_across_tables};
pub use shape::{StatementKind, rows_labels, squeeze, statement_kind};
pub use shared::{describe_node, reads_table};
pub use writes::WriteFacts;

use crate::indexes::{AdmittedCatalog, catalog::SearchIndex};
use crate::query_family::judged::{Judged, judged};
use crate::work_share;
use culprit_check_kit::index_findings::plan_target_in;
use culprit_check_kit::predicate_columns::predicate_columns;
use fix::*;
use rewrite::narrowing_above;
use shape::calls;

pub const ID: &str = SharedCheck::HeavyQuery.name();

/// Only an admitted native plan can supply a catalog-qualified lookup.
pub struct StatementPlan {
    pub policy: PlanPolicy,
    pub key_lookups: Option<PlanInsight>,
}

/// The portable check owns the proof of work for one statement.
#[derive(Default)]
pub struct QueryProof {
    pub position: usize,
    pub plan_policy: Option<PlanPolicy>,
    pub cheap_plan: bool,
    pub kind: Option<StatementKind>,
    pub key_lookups: Option<PlanInsight>,
    pub indexable_scans: Vec<u32>,
    pub write: WriteFacts,
    pub counter: Option<bool>,
    pub verb: Option<&'static str>,
    pub material_index_work: bool,
    pub statistics_maintenance: bool,
    pub session_statement: bool,
}

/// Only these queries come from the admitted snapshot. Each read is keyed by its selected row position.
pub trait Observations: Send + Sync {
    fn plan(&self, position: usize) -> Option<StatementPlan>;
    fn rules(&self) -> &'static culprit_check_kit::engine_policy::PlanAnalysisPolicy;
    fn permits_table(&self, schema: &str, table: &str) -> bool;
    fn lock_holder(&self, position: usize) -> LockHolder;
}

pub struct Context<'a> {
    pub snapshot: &'a SnapshotBaseFields,
    pub profile: &'static Profile,
    pub support: &'a dyn Observations,
    pub history: IntervalHistoryPolicy,
    pub complete: bool,
    catalog: &'a AdmittedCatalog<'a>,
    tables: std::cell::OnceCell<crate::table_catalog::TableCatalogIndex>,
}

impl Context<'_> {
    pub fn handle(&self, query: &QueryStat) -> culprit_check_kit::statement_handle::Handle {
        self.support.rules().query_handle_of(query, self.profile.grammar())
    }

    /// Resolve portable observations for one selected row, using only its admitted plan.
    pub fn read(&self, position: usize, query: &QueryStat) -> QueryProof {
        let mut proof = QueryProof {
            position,
            statistics_maintenance: self.support.rules().statistics_maintenance_operation(&query.text).is_some(),
            ..Default::default()
        };
        if let Some(observation) = self.support.plan(position) {
            proof.plan_policy = Some(observation.policy);
            proof.key_lookups = observation.key_lookups;
        }
        let plan = admitted_plan(query, &proof);
        if let Some(input) = plan {
            let context = crate::plan_runs::query_run_context(query, self.profile.statement_metrics().reads);
            proof.cheap_plan = crate::plan_runs::runs_cheaply_with_context(input, &context);
            if let Some(reading) = crate::indexes::filter_groups::PlanReading::application(position, query, input) {
                proof.indexable_scans = reading.indexable_nodes(
                    self.snapshot.workload.as_ref(),
                    self.profile,
                    self.catalog,
                    |schema, table| self.support.permits_table(schema, table),
                );
            }
        }
        proof.kind = Some(statement_kind(&query.text, self.profile, plan));
        proof.verb =
            culprit_check_kit::statement_handle::first_verb(&query.text, self.profile.grammar()).map(|(_, verb)| verb);
        proof.session_statement = culprit_model::sql::is_session_statement(&query.text);
        proof.material_index_work = plan.is_some()
            && culprit_check_kit::workload_finding::index_work_is_material(
                self.snapshot.workload.as_ref(),
                self.complete,
                &[query],
            );
        if proof.kind == Some(StatementKind::Write) {
            if proof.verb == Some("update") {
                let grammar = plan.map_or_else(|| self.profile.grammar(), |input| input.policy().grammar());
                proof.counter =
                    crate::chatty_query::returned_increment(&query.text, grammar).map(|update| update.isolated);
            }
            proof.write = WriteFacts::observe(self, query, &proof);
        }
        proof
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(
        SharedCheck::HeavyQuery,
        Category::Queries,
        culprit_check_kit::who::HEAVY_STATEMENT,
        &[Requirement::Query(QueryMeasure::Work)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.heavy_query.info.title"),
            description: culprit_model::t!("check.heavy_query.info.description"),
        },
    );
    decl.refine_role = Some(FindingRole::HeavyQuery);
    decl.work = Some(culprit_model::workload::share::WorkMeasure::Elapsed);
    decl
});

pub struct HeavyDiagnosis<'a> {
    plans: CheckPlans<'a>,
    catalog: AdmittedCatalog<'a>,
    support: Box<dyn Observations + 'a>,
    history: IntervalHistoryPolicy,
}

impl<'a> HeavyDiagnosis<'a> {
    pub fn bind(
        plans: CheckPlans<'a>,
        catalog: AdmittedCatalog<'a>,
        support: Box<dyn Observations + 'a>,
        history: IntervalHistoryPolicy,
    ) -> Self {
        Self { plans, catalog, support, history }
    }

    pub fn context<'s>(&'s self, base: &'s SnapshotBaseFields, profile: &'static Profile, complete: bool) -> Context<'s>
    where
        'a: 's,
    {
        Context {
            snapshot: base,
            profile,
            catalog: &self.catalog,
            support: self.support.as_ref(),
            history: self.history,
            tables: std::cell::OnceCell::new(),
            complete,
        }
    }
}

impl Diagnosis for HeavyDiagnosis<'_> {
    type Case<'s> = HeavyCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    /// Statements that stopped running don't take the places of those that still run.
    fn list(&self, case: &Self::Case<'_>) -> Option<WorstCases> {
        let workload = case.snapshot.workload.as_ref();
        let history = case.statement.queries.iter().all(|query| query_is_history(workload, query, case.complete));
        Some(WorstCases { most: 6, of: if history { "stopped" } else { "running" } })
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let profile = self.catalog.require_scan(scan)?;
        let base = scan.base().fields();
        let Some(workload) = &base.workload else { return Ok(Vec::new()) };
        let complete = complete_workload(workload, &base.sources);
        let application = workload
            .queries
            .iter()
            .enumerate()
            .filter(|(position, _)| scan.application_query_profile(*position, self.plans).is_some());
        let share = |statement: &Judged<'_>| -> f64 {
            statement.queries.iter().map(|query| workload.statement_share(query)).sum()
        };
        let mut selected = judged(workload, application);
        selected.retain(|statement| is_heavy_share(share(statement)));
        selected.sort_by(|a, b| share(b).total_cmp(&share(a)));
        selected.sort_by_key(|statement| {
            statement.queries.iter().all(|query| query_is_history(Some(workload), query, complete))
        });
        let cx = self.context(base, profile, complete);
        let judge = |statement: Judged<'s>| {
            let proof = cx.read(statement.position, statement.query);
            decision(decide(&cx, base, statement, proof))
        };
        Ok(selected.into_iter().map(judge).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            severity: case.severity,
            confidence: case.confidence,
            actionability: case.actionability,
            category: DECLARATION.category,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let cx = self.context(case.snapshot, case.profile, case.complete);
        render(&cx, case)
    }
}

culprit_check_kit::diagnose!(HeavyDiagnosis<'_>);

pub fn decision(case: HeavyCase<'_>) -> Decision<HeavyCase<'_>> {
    let share = case.impact.share;
    let score = culprit_check_kit::share_score(share);
    let score = if case.ranked_low { score.min(culprit_check_kit::severity_score(Severity::Low)) } else { score };
    let subject_key = case.statement.query.id.clone();
    let subject = Subject { kind: SubjectKind::Query, name: subject_key.clone() };
    let evidence = Evidence {
        impact: ImpactEvidence {
            score: ScoreBasis::Explicit(score),
            db_time_share: Some(share),
            time_ms_per_day: case.impact.per_day_ms,
        },
        metrics: case.metrics.iter().map(|metric| metric.evidence()).collect(),
        queries: case
            .statement
            .queries
            .iter()
            .map(|query| {
                let shown = std::ptr::eq(*query, case.statement.query);
                QueryRef { id: query.id.clone(), plan_node: case.plan_node.filter(|_| shown), note: None }
            })
            .collect(),
        ..Default::default()
    };
    let recorded_statement = case.recorded.clone();
    let mut facts = FindingFacts { focuses_plan_view: true, recorded_statement, ..Default::default() };
    if let Lead::Step { plan, share: None, .. } = case.lead {
        facts.uncosted_plan_explained = (!plan.uncosted_steps().is_empty()).then_some(true);
    }
    if matches!(case.remedy, Remedy::Measure { .. }) {
        facts.advice.disposition = AdviceDisposition::GatherRuntimeEvidence;
    }
    facts.advice.running_totals_explained = matches!(case.verify, Verify::Scan(_))
        && case.snapshot.workload.as_ref().is_some_and(|workload| !workload.is_windowed());
    let tense = if case.stopped { Tense::Historical } else { Tense::Current };
    Decision { case, subject_key, subject, evidence, facts, rate_basis: Default::default(), tense }
}

fn totals_basis(cx: &Context<'_>, query: &QueryStat) -> Option<String> {
    culprit_check_kit::query_health::totals_basis(cx.snapshot.workload.as_ref()?, query)
}

/// None of them runs any more. One statement can have several.
fn is_stopped(cx: &Context<'_>, queries: &[&QueryStat]) -> bool {
    let stopped = |workload, query| query_stopped(workload, query, cx.complete).is_some();
    let workload = cx.snapshot.workload.as_ref();
    workload.is_some_and(|workload| queries.iter().all(|query| stopped(workload, query)))
}

fn indexes_on<'a>(indexes: &'a [IndexStat], schema: &'a str, table: &'a str) -> impl Iterator<Item = &'a IndexStat> {
    indexes
        .iter()
        .filter(move |index| index.schema.eq_ignore_ascii_case(schema) && index.table.eq_ignore_ascii_case(table))
}

fn log_name(log: WriteLog) -> &'static str {
    match log {
        WriteLog::Unavailable => "unavailable",
        WriteLog::Wal => "wal",
        WriteLog::TransactionLog => "transaction_log",
    }
}

fn time_noun(workload: Option<&Workload>) -> String {
    t!(
        "queries.time_noun",
        of = if workload.is_some_and(|w| w.kind() == Some(WorkloadKind::SlowLog)) { "slow_log" } else { "database" }
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shows {
    FewerRuns,
    CheaperRuns,
}
impl Shows {
    fn between(self) -> String {
        match self {
            Self::FewerRuns => t!("queries.shows.fewer_runs"),
            Self::CheaperRuns => t!("queries.shows.cheaper_runs"),
        }
    }
}

fn verify_between_scans(cx: &Context<'_>, between: &str, session_statement: bool) -> Option<String> {
    let source = cx.snapshot.workload.as_ref().filter(|w| !w.is_windowed())?.source_name();
    let mut lines = vec![
        t!("queries.verify.running_totals", source = source, queries = t!("queries.verify.this_query")),
        t!("queries.verify.what_changed", command = crate::indexes::wording::WHAT_CHANGED_COMMAND, between = between),
    ];
    if !session_statement {
        lines.push(t!("queries.verify.rewritten"));
    }
    Some(lines.join(" "))
}
pub struct HeavyCase<'a> {
    snapshot: &'a SnapshotBaseFields,
    statement: Judged<'a>,
    /// What the source recorded for the whole statement, and what else it did most of.
    recorded: Option<Box<FindingStatement>>,
    complete: bool,
    proof: QueryProof,
    metrics: Vec<metrics::Measurement>,
    profile: &'static Profile,
    plan: Option<&'a Plan>,
    /// Weighed, rated and graded on what Culprit's scans measured of it where they did (`query_impact`), the same
    /// figures the title, the summary and every list of statements state.
    impact: QueryImpact,
    pub severity: Severity,
    /// Its score held to a low finding's: a deliberate pause holds a connection, not the server's resources.
    pub ranked_low: bool,
    confidence: Confidence,
    pub actionability: Actionability,
    kind: StatementKind,
    /// It stopped running: told in the past.
    stopped: bool,
    /// What Culprit's own scans measured of a recent entry.
    recent: Option<ScanSpan>,
    pub title: TitleForm,
    /// What explains its time, said after its share.
    pub lead: Lead<'a>,
    /// The wait that takes most of its time, where the time is not idle.
    pub wait: Option<DominantWait<'a>>,
    /// It is optimizer statistics maintenance, not an update of application rows.
    statistics_maintenance: bool,
    pub remedy: Remedy<'a>,
    pub verify: Verify,
    /// The plan step the finding points at.
    pub plan_node: Option<u32>,
}

/// What a heavy statement's title says of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TitleForm {
    /// Its share of database time, and, where its time is idle ([`Lead::Idle`]), what it does instead.
    Share,
    /// A read whose runs return less than a row: the pages (rows examined, MySQL) a run reads to return that.
    ReadsForNothing { reads: f64, returns: Returns },
    /// A read that reads at least [`MANY_READS_PER_ROW`] for every row it returns: that many.
    ManyReadsPerRow(f64),
}

/// What a read's runs return, where it is less than a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returns {
    Nothing,
    LessThanARow,
}

impl Returns {
    /// Its case in a message's `{returns, select, ..}`.
    fn select(self) -> &'static str {
        match self {
            Returns::Nothing => "nothing",
            Returns::LessThanARow => "less_than_a_row",
        }
    }
}

/// The event a write's triggers fire on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerEvent {
    Insert,
    Update,
    Delete,
    /// A MERGE or REPLACE: any of them.
    Write,
}

impl TriggerEvent {
    /// Its case in a message's `{event, select, ..}`.
    fn select(self) -> &'static str {
        match self {
            TriggerEvent::Insert => "insert",
            TriggerEvent::Update => "update",
            TriggerEvent::Delete => "delete",
            TriggerEvent::Write => "write",
        }
    }
}

/// What explains a heavy statement's time, the first of these that applies.
pub enum Lead<'a> {
    /// Its time isn't work: it sleeps, or waits.
    Idle(Idle),
    /// The step of its plan that does the work, with the share of the plan's estimated cost on it where the plan can
    /// state one: beside a step it puts no cost on, a scan would read as "100%".
    Step { plan: PlanInput<'a>, node: &'a PlanNode, share: Option<f64> },
    /// A seek's residual filter may explain the reads, but only an actual plan can establish its row counts.
    Lookups(ResidualRead<'a>),
    /// A write whose plan costs next to nothing whatever its runs cost: the time is the write itself.
    CheapWrite,
    /// A plan that does no real work (a point lookup), run cheaply as measured: its time is the call itself, so no
    /// step of it is the lead. Where its time waits for storage, with the pages a run reads (`storage_reads`): the few
    /// it reads come from disk, so it isn't how often it runs alone.
    CheapPlan { storage_reads: Option<f64> },
    /// Costed under the bar every step's share needs, yet not cheap because a step reads a whole table: no share of
    /// the time is put on that step, but it is the one the fix is about.
    WholeScan { plan: &'a Plan, node: &'a PlanNode },
    /// Nothing the plan or the statement's waits show.
    Unexplained,
}

/// How the verify step checks the change.
pub enum Verify {
    /// By what a later scan shows ([`verify_line`]).
    Scan(Expect),
    /// The rewrite's own comparison of the original and the rewritten query, quoted from its observation.
    Quoted(String),
    /// By later statistics refreshes under comparable load.
    StatisticsRefreshes,
}

fn admitted_plan<'a>(q: &'a QueryStat, proof: &QueryProof) -> Option<PlanInput<'a>> {
    q.plan.as_ref().zip(proof.plan_policy).and_then(|(plan, policy)| PlanInput::for_policy(plan, policy).ok())
}

pub fn decide<'a>(
    cx: &Context<'_>,
    snapshot: &'a SnapshotBaseFields,
    statement: Judged<'a>,
    proof: QueryProof,
) -> HeavyCase<'a> {
    let w = snapshot.workload.as_ref().expect("workload present");
    let q = statement.query;
    let impact = query_impact(w, &statement.queries).expect("query present");
    let scans = w.scans_of(q);
    // Runs a day at the pace it ran: over Culprit's scans where they measured it, a burst's own total, never
    // extrapolated to a day.
    let per_day_runs =
        scans.map(|s| s.per_day(s.runs)).or_else(|| rate_per_day_of(w, &statement.queries, statement.runs()));
    let input = admitted_plan(q, &proof);
    let kind = proof.kind.unwrap_or(StatementKind::Other);
    let profile = cx.profile;
    let idle = idle_time(cx.history.wait_source(w.kind()), q, profile.statement_metrics().reads);
    let hot = input.and_then(|p| Some((p, culprit_plans::insights::working_step_in(p)?))).filter(|_| idle.is_none());
    // A plan that does no real work (a point lookup), run cheaply as measured.
    let cheap_plan = input.is_some() && proof.cheap_plan;
    // A residual filter may explain the reads, but only an actual plan can establish its row counts.
    let title = title_form(q, kind, idle.is_some());
    let lookups = match title {
        TitleForm::ReadsForNothing { reads, returns } if hot.is_none() => {
            input.and_then(|plan| residual_read(cx, plan, reads, returns))
        }
        _ => None,
    };
    // Costed under the bar every step's share needs, yet not cheap because a step reads a whole table.
    let whole_scan = input
        .filter(|_| hot.is_none() && idle.is_none() && lookups.is_none() && !cheap_plan)
        .and_then(|p| Some((p, whole_table_scan(p.wire())?)));
    let wait = dominant_wait(q).filter(|_| idle.is_none());
    let mut severity = severity_for_statement_share(w, &statement.queries, impact.share);
    let mut ranked_low = false;
    let mut confidence = Confidence::High;
    let mut plan_node = hot.map(|(_, n)| n.id);
    let (mut remedy, mut verify) = match &idle {
        Some(idle) => {
            if matches!(idle.kind(), IdleKind::Sleep | IdleKind::AppLock) {
                // A deliberate pause holds a connection, not the server's resources: listed, ranked low.
                severity = Severity::Low;
                ranked_low = true;
            }
            confidence = idle.confidence;
            (Remedy::Idle(idle.kind()), Verify::Scan(idle.verify()))
        }
        None => {
            // The next steps tied to one operator: measure a seek's residual filter, or inspect a whole-table read.
            let step = match (&lookups, whole_scan) {
                (Some(lookups), _) => Some((
                    lookups.check().id,
                    Remedy::Measure { schema: lookups.schema.clone(), table: lookups.table.clone() },
                )),
                (None, Some((plan, node))) => {
                    scan_step(&proof, plan, node, q, kind).map(|step| (node.id, Remedy::ScanStep(step)))
                }
                _ => None,
            };
            let (remedy, lever) = match step {
                Some((node, remedy)) => {
                    plan_node = Some(node);
                    (remedy, Shows::CheaperRuns)
                }
                None => heavy_remedy(cx, &proof, hot, per_day_runs, q, kind, cheap_plan),
            };
            let expect = match (&lookups, &wait) {
                (Some(_), _) => Expect::Measure,
                // A material I/O wait needs equivalent-work I/O and runtime measurements before and after a change.
                (None, Some(wait))
                    if wait.on == WaitOn::Storage && matches!(kind, StatementKind::Read | StatementKind::Aggregate) =>
                {
                    Expect::Storage
                }
                _ if proof.session_statement => Expect::Session,
                // A fix that cuts runs leaves what one run reads as it was (or more, once the cheap runs are skipped
                // or a batch carries more rows): what moves is how often it runs, and its time with it.
                _ if proof.counter.is_some() => Expect::Counter,
                _ if lever == Shows::FewerRuns => Expect::FewerRuns,
                _ => Expect::CheaperRuns,
            };
            (remedy, Verify::Scan(expect))
        }
    };
    let statistics_maintenance = proof.statistics_maintenance;
    if statistics_maintenance {
        (remedy, verify) = (Remedy::StatisticsMaintenance, Verify::StatisticsRefreshes);
    }
    let mut actionability = Actionability::default();
    if let Some(rewrite) = input.and_then(|plan| catalog(cx).late_filter_rewrite(q, plan, kind)) {
        plan_node = rewrite.nodes.first().copied();
        verify = Verify::Quoted(rewrite.verify.to_string());
        remedy = Remedy::Rewrite(rewrite);
        if !proof.material_index_work {
            actionability = Actionability::Information;
        }
    }
    let lead = match (idle, hot, lookups) {
        (Some(idle), _, _) => Lead::Idle(idle),
        (None, Some((plan, node)), _) => Lead::Step { plan, node, share: plan.step_share(node) },
        (None, None, Some(lookups)) => Lead::Lookups(lookups),
        _ if cheap_plan && kind == StatementKind::Write => Lead::CheapWrite,
        _ if cheap_plan => Lead::CheapPlan {
            storage_reads: wait.as_ref().filter(|w| w.on == WaitOn::Storage).and(q.reads_per_execution()),
        },
        _ => match whole_scan {
            Some((input, node)) => Lead::WholeScan { plan: input.wire(), node },
            None => Lead::Unexplained,
        },
    };
    let readings = metrics::read(w, &statement, scans, &proof, kind, profile, impact.share);
    HeavyCase {
        snapshot,
        recorded: statement.family.and_then(|family| work_share::facts(w, family)),
        complete: cx.complete,
        metrics: readings,
        profile,
        plan: input.map(|p| p.wire()),
        impact,
        severity,
        ranked_low,
        confidence,
        actionability,
        kind,
        stopped: is_stopped(cx, &statement.queries),
        statement,
        recent: scans
            .filter(|s| s.is_recent(q) && s.share() > w.share_of(q.total_time_ms, q) && !w.cadence(q).is_burst()),
        title,
        lead,
        wait,
        proof,
        statistics_maintenance,
        remedy,
        verify,
        plan_node,
    }
}

/// Only ordinary reads return what they find. Aggregates and writes do not
/// measure wasted work by rows returned. A sub-row result is costed per run.
fn title_form<P, C, V, W>(q: &QueryStat<P, C, V, W>, kind: StatementKind, idle: bool) -> TitleForm {
    if idle || kind != StatementKind::Read {
        return TitleForm::Share;
    }
    let Some((reads, rows)) = q.reads_per_execution().zip(q.rows_per_execution()) else {
        return TitleForm::Share;
    };
    if reads_for_nothing(reads, rows) {
        let returns = if rows <= 0.0 { Returns::Nothing } else { Returns::LessThanARow };
        return TitleForm::ReadsForNothing { reads, returns };
    }
    let per_row = reads / rows.max(1.0);
    if per_row >= MANY_READS_PER_ROW { TitleForm::ManyReadsPerRow(per_row) } else { TitleForm::Share }
}

/// Restate only a share title. A title naming wasted reads is already more specific.
pub(crate) fn title_with_cost<P, C, V, W: ExaminedWait>(
    cost: &Message,
    query: &QueryStat<P, C, V, W>,
    handle: Message,
    profile: &Profile,
    input: Option<PlanInput<'_>>,
    source: WaitSource,
    stopped: bool,
) -> Option<Message> {
    let kind = statement_kind(&query.text, profile, input);
    let idle = idle_time(source, query, profile.statement_metrics().reads);
    if title_form(query, kind, idle.is_some()) != TitleForm::Share {
        return None;
    }
    let tense = if stopped { "past" } else { "present" };
    Some(match idle {
        Some(idle) => culprit_model::message!(
            "check.heavy_query.title.cost_idle",
            handle = handle,
            tense = tense,
            cost = cost,
            idle = culprit_model::i18n::recipe(|| idle.title_tail(profile))
        ),
        None => culprit_model::message!("check.heavy_query.title.cost", handle = handle, tense = tense, cost = cost),
    })
}

fn render(cx: &Context<'_>, case: &HeavyCase<'_>) -> Words {
    let q = case.statement.query;
    let snapshot = cx.snapshot;
    let handle = query_title(cx, q);
    let time = time_noun(snapshot.workload.as_ref());
    let mut f = Words::default();
    let slow = snapshot.workload.as_ref().is_some_and(|w| w.kind() == Some(WorkloadKind::SlowLog));
    if slow {
        f.impact_label = t!("queries.impact.slow_log_share", share = format::percent(case.impact.share));
    } else {
        f.impact_label = format::database_time_share(case.impact.share);
        f.impact_label_key = culprit_model::i18n::catalog_key_text(key!("support.impact.share")).to_owned();
    }
    let share = format::percent(case.impact.share);
    let read_unit = case.profile.statement_metrics().reads;
    let rows_examined = matches!(read_unit, ReadUnit::RowsExamined | ReadUnit::RowsRead);
    // A statement that stopped running is told in the past: it took its share until it stopped, whatever it spent the
    // time on.
    let tense = if case.stopped { "past" } else { "present" };
    f.title = match case.title {
        TitleForm::Share => match &case.lead {
            Lead::Idle(idle) => t!(
                "check.heavy_query.title.share_idle",
                handle = &handle,
                tense = tense,
                share = &share,
                time = &time,
                idle = idle.title_tail(case.profile)
            ),
            _ => t!("check.heavy_query.title.share", handle = &handle, tense = tense, share = &share, time = &time),
        },
        TitleForm::ReadsForNothing { reads: n, returns } => {
            let (reads, returns) = (format::count(n), returns.select());
            if rows_examined {
                t!(
                    "check.heavy_query.title.reads_for_nothing_rows_examined",
                    handle = &handle,
                    tense = tense,
                    n = n,
                    reads = reads,
                    returns = returns
                )
            } else {
                t!(
                    "check.heavy_query.title.reads_for_nothing_pages",
                    handle = &handle,
                    tense = tense,
                    n = n,
                    reads = reads,
                    returns = returns
                )
            }
        }
        TitleForm::ManyReadsPerRow(r) => {
            let reads = format::count(r);
            if rows_examined {
                t!(
                    "check.heavy_query.title.reads_per_row_rows_examined",
                    handle = &handle,
                    tense = tense,
                    n = r,
                    reads = reads
                )
            } else {
                t!("check.heavy_query.title.reads_per_row_pages", handle = &handle, tense = tense, n = r, reads = reads)
            }
        }
    };
    let workload = snapshot.workload.as_ref();
    // With time the source couldn't attribute, the share is of what it could.
    let of = match workload.filter(|w| w.untracked_time_ms.is_some()) {
        Some(w) => t!("check.heavy_query.summary.of_attributed", time = time, source = w.source_name()),
        None => t!("check.heavy_query.summary.of_all", time = time),
    };
    let window = workload.map(Workload::window_phrase).unwrap_or_default();
    let mut summary = vec![match &case.recent {
        _ if case.statement.is_several() => t!(
            "check.heavy_query.summary.together",
            runs = runs_of_all(workload, &case.statement.queries),
            mean = format::duration(case.statement.time_ms() / case.statement.runs().max(1.0)),
            share = &share,
            of = &of,
            window = &window
        ),
        Some(s) => t!(
            "check.heavy_query.summary.recent",
            source = workload.map_or_else(|| t!("check.heavy_query.the_statistics"), |w| w.source_name()),
            runs = format::count(s.runs),
            executions = format::count(q.executions),
            length = s.length(),
            per_day = format::count(s.per_day(s.runs)),
            mean = format::duration(s.time_ms / s.runs.max(1.0)),
            share = &share,
            window = &window,
            totals_share = format::percent(workload.map_or(0.0, |w| w.share_of(q.total_time_ms, q)))
        ),
        // What runs now, where the source's totals go back further than Culprit's scans: their figures, with the
        // totals' beside them where those differ twofold.
        None => scans_sentence(workload, q, &of).unwrap_or_else(|| {
            let (runs, when) = statement_runs(workload, q);
            let mean = format::duration(q.mean_time_ms);
            match q.few_runs_took().filter(|_| q.executions > 1.0) {
                // Two runs far apart: what each took, never an average that hides it.
                Some(took) => t!(
                    "check.heavy_query.summary.ran_taking",
                    runs = runs,
                    took = took,
                    when = when,
                    share = &share,
                    of = &of,
                    window = &window
                ),
                None if q.executions > 1.0 => t!(
                    "check.heavy_query.summary.ran_on_average",
                    runs = runs,
                    mean = mean,
                    when = when,
                    share = &share,
                    of = &of,
                    window = &window
                ),
                None => t!(
                    "check.heavy_query.summary.ran_at",
                    runs = runs,
                    mean = mean,
                    when = when,
                    share = &share,
                    of = &of,
                    window = &window
                ),
            }
        }),
    }];
    if let Some(shown) = q.native_identity.as_ref().filter(|_| case.statement.is_several()) {
        summary.push(t!("check.heavy_query.summary.costliest_id", id = &shown.query_id));
    }
    let waits = WaitWords::new(cx.profile, cx.profile.server_name(&snapshot.server), workload, q);
    match &case.lead {
        Lead::Idle(idle) => summary.push(idle.evidence(&waits)),
        Lead::Step { plan, node, share } => {
            // Rows-examined measurements describe what the step reads when it is the plan's only table.
            let examined = q.reads_per_execution().filter(|_| rows_examined);
            let step = describe_node(plan.wire(), node, examined);
            summary.push(match share {
                Some(s) => t!("check.heavy_query.summary.step_share", share = format::percent(*s), step = step),
                None => uncosted_step(case.profile.server_name(&snapshot.server), *plan, &step),
            });
        }
        Lead::Lookups(lookups) => summary.push(lookups.evidence()),
        Lead::CheapWrite => summary.push(write_cost(cx, q, &case.proof)),
        Lead::CheapPlan { storage_reads: Some(reads) } => {
            let n = reads.round().max(1.0);
            let reads = format::count(n);
            summary.push(if rows_examined {
                t!("check.heavy_query.summary.cheap_plan_reads_rows_examined", n = n, reads = reads)
            } else {
                t!("check.heavy_query.summary.cheap_plan_reads_pages", n = n, reads = reads)
            });
        }
        Lead::CheapPlan { storage_reads: None } => summary.push(t!("check.heavy_query.summary.cheap_plan")),
        Lead::WholeScan { plan, node } => {
            // No share of the cost is put on the scan under the bar, but that every run reads its table is the plan's
            // own.
            let step = describe_node(plan, node, q.reads_per_execution().filter(|_| rows_examined));
            summary.push(t!("check.heavy_query.summary.whole_scan", step = step));
        }
        Lead::Unexplained => {}
    }
    if let Some(wait) = &case.wait {
        summary.push(wait.sentence(&waits));
    }
    if let Some((table, event, names)) = &case.proof.write.triggers {
        summary.push(t!(
            "check.heavy_query.summary.triggers",
            table = table,
            count = names.len(),
            event = event.select(),
            names = names.join(", ")
        ));
    }
    if case.statistics_maintenance {
        summary.push(t!("check.heavy_query.summary.statistics_maintenance"));
    }
    if let Some(recorded) = &case.recorded {
        summary.extend(work_share::whole_statement(recorded, WorkMeasure::Elapsed));
    }
    f.summary = summary.join(" ");
    for metric in &case.metrics {
        let (mut label, text) = metric.word(cx, case.kind);
        if metric.uses_totals_basis()
            && let Some(basis) = totals_basis(cx, q)
        {
            label = t!("common.metric.over", label = label, span = basis);
        }
        f.metric_labels.push(label);
        f.metric_texts.push(text);
    }
    f.fix = Some(case.remedy.fix(cx, q, &case.proof, case.plan));
    f.verify = vec![match &case.verify {
        Verify::Scan(expect) => verify_line(cx, *expect, case.proof.session_statement),
        Verify::Quoted(line) => line.clone(),
        Verify::StatisticsRefreshes => t!("check.heavy_query.verify.statistics_refreshes"),
    }];
    f
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Expect {
    /// The cause is not known yet: get operator measurements before prescribing a change.
    Measure,
    /// Compare measured I/O and execution time under equivalent useful work.
    Storage,
    /// Compare native wait totals and execution time without assuming exclusive elapsed-time accounting.
    RecordedWait,
    /// A fix that makes each run cheaper: its reads and time per run drop.
    CheaperRuns,
    /// A fix that cuts runs (a cache, a skipped or batched call, a rarer poll): fewer runs and less time in all, while
    /// what one run reads and takes stays, or rises.
    FewerRuns,
    /// A counter's calls may be required to allocate numbers and return state atomically.
    Counter,
    /// A session statement: evaluate avoidable overhead without removing required session or transaction work.
    Session,
    /// Its average run, toward what its reads take (a wait taken away).
    Average,
    /// Its time, or that it stops running (a pause or an application lock taken away).
    TimeOrStops,
}

pub fn verify_line(cx: &Context<'_>, expect: Expect, session_statement: bool) -> String {
    let read_unit = cx.profile.statement_metrics().reads;
    if matches!(expect, Expect::Measure) {
        return match read_unit {
            ReadUnit::RowsRead => t!("check.heavy_query.verify.measure_rows_read"),
            ReadUnit::RowsExamined => t!("check.heavy_query.verify.measure_rows_examined"),
            ReadUnit::Pages => t!("check.heavy_query.verify.measure_pages"),
        };
    }
    let between = match expect {
        Expect::Measure => unreachable!(),
        Expect::Storage => t!("check.heavy_query.verify.between.storage"),
        Expect::RecordedWait => t!("check.heavy_query.verify.between.recorded_wait"),
        Expect::CheaperRuns => Shows::CheaperRuns.between(),
        Expect::FewerRuns => Shows::FewerRuns.between(),
        Expect::Counter => t!("check.heavy_query.verify.between.counter"),
        Expect::Session => t!("check.heavy_query.verify.between.session"),
        Expect::Average => t!("check.heavy_query.verify.between.average"),
        Expect::TimeOrStops => t!("check.heavy_query.verify.between.time_or_stops"),
    };
    if let Some(line) = verify_between_scans(cx, &between, session_statement) {
        return line;
    }
    let time = time_noun(cx.snapshot.workload.as_ref());
    match expect {
        Expect::Measure => unreachable!(),
        Expect::Storage => t!("check.heavy_query.verify.storage"),
        Expect::RecordedWait => t!("check.heavy_query.verify.recorded_wait"),
        Expect::CheaperRuns if matches!(read_unit, ReadUnit::RowsExamined | ReadUnit::RowsRead) => {
            t!("check.heavy_query.verify.cheaper_runs_rows_examined", time = time)
        }
        Expect::CheaperRuns => t!("check.heavy_query.verify.cheaper_runs_pages", time = time),
        Expect::FewerRuns => t!("check.heavy_query.verify.fewer_runs", time = time),
        Expect::Counter => t!("check.heavy_query.verify.counter"),
        Expect::Session => t!("check.heavy_query.verify.session"),
        Expect::Average => t!("check.heavy_query.verify.average"),
        Expect::TimeOrStops => t!("check.heavy_query.verify.time_or_stops"),
    }
}

/// Reads per row returned from which a read's title says so, and an aggregate's result is worth keeping up to date
/// instead of recomputing: thousands of pages (rows examined, MySQL) folded into each row it returns.
pub(super) const MANY_READS_PER_ROW: f64 = 1000.0;

/// The costliest step of a plan that puts no cost on another step doing work ([`Plan::uncosted_steps`]: MySQL's
/// filesort and temporary tables), or whose rows rest on a guess, in plain words: " Its only step with a cost is a table
/// scan of shop.orders that examines 500K rows a run (MySQL puts no cost on the sort)." No share is said:
/// [`Plan::step_share`] gives none.
fn uncosted_step(engine_name: &str, input: PlanInput<'_>, step: &str) -> String {
    let mut steps: Vec<Uncosted> = Vec::new();
    for n in input.uncosted_steps() {
        let temporary = [Some(n.op.as_str()), n.detail.as_deref()]
            .into_iter()
            .flatten()
            .any(|t| t.to_ascii_lowercase().contains("temporary"));
        let what = match n.kind {
            _ if temporary => Uncosted::TemporaryTable,
            NodeKind::Sort => Uncosted::Sort,
            NodeKind::Aggregate => Uncosted::Grouping,
            _ => Uncosted::Spool,
        };
        if !steps.contains(&what) {
            steps.push(what);
        }
    }
    if steps.is_empty() {
        return t!("check.heavy_query.summary.step_costed_highest", step = step);
    }
    let uncosted: Vec<String> = steps
        .into_iter()
        .map(|what| match what {
            Uncosted::TemporaryTable => t!("check.heavy_query.uncosted.temporary_table"),
            Uncosted::Sort => t!("check.heavy_query.uncosted.sort"),
            Uncosted::Grouping => t!("check.heavy_query.uncosted.grouping"),
            Uncosted::Spool => t!("check.heavy_query.uncosted.spool"),
        })
        .collect();
    let (engine, uncosted) = (engine_name, format::list(&uncosted));
    let costed = input.wire().nodes().into_iter().filter(|n| n.self_cost > 0.0).count();
    if costed <= 1 {
        t!("check.heavy_query.summary.only_costed_step", step = step, engine = engine, uncosted = uncosted)
    } else {
        t!("check.heavy_query.summary.costliest_costed_step", step = step, engine = engine, uncosted = uncosted)
    }
}

/// A step doing work that its plan puts no cost on ([`Plan::uncosted_steps`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Uncosted {
    TemporaryTable,
    Sort,
    Grouping,
    Spool,
}

/// The costliest step that reads a whole table, in a plan that weighs its steps: what keeps a plan costed under the bar
/// from running cheaply ([`culprit_plans::insights::runs_cheaply`]), since a scan costs more as its table grows.
fn whole_table_scan(plan: &Plan) -> Option<&PlanNode> {
    if !plan.weighed() {
        return None;
    }
    // A scan that stops at its first rows (under a TOP, in index order) doesn't read its table whole.
    plan.nodes().into_iter().filter(|n| n.reads_table_whole()).max_by(|a, b| a.self_cost.total_cmp(&b.self_cost))
}

/// A fix in words only: what the application changes.
pub(super) fn advice(summary: String) -> Fix {
    Fix { summary, sql: None, cost: None }
}

fn catalog<'a>(cx: &'a Context<'a>) -> RewriteCatalog<'a, impl Clone + Iterator<Item = SearchIndex<'a>>> {
    RewriteCatalog {
        plan: cx.profile.plan,
        database: &cx.snapshot.server.database,
        indexes: cx.catalog.search_indexes(),
        qualified: cx.catalog.available(),
    }
}

fn query_title(cx: &Context<'_>, query: &QueryStat) -> String {
    cx.handle(query).leading_words()
}

#[cfg(test)]
mod tests;
