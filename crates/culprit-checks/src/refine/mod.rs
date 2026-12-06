//! Portable cross-finding refinement rules over admitted catalog, workload, and typed proofs.
//!
//! Each rule fixes, once for every check and engine, what no single check can see on its own:
//! two checks describing one cause, or a finding that rests on statements whose cost is behind them.

pub mod coverage;
pub mod indexes;
pub mod lifecycle;
pub mod maintenance;
pub mod merge;
pub mod presentation;
pub mod queries;
pub mod writes;

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::evidence::ran_once as kit_ran_once;
use culprit_check_kit::evidence::requirements::workload_absence_problem;
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::statement_handle::{
    Handle, app_queries_with_profile, first_verb, names_table, statement_handle_of, write_target_in,
};
use culprit_check_kit::workload_finding::{query_impact, slow_log_only};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{
    Finding, FindingCause, FindingFacts, FindingRole, FixActionKind, SubjectKind, WorkloadDependency,
};
use culprit_model::plan::{NativePlanFacts, NodeKind, PlanWire, PortablePlan};
use culprit_model::refinement::RefinementDecision;
use culprit_model::resources::{CleanupHorizon, SizeBaseline};
use culprit_model::sql::main_statement;
use culprit_model::waits::WaitStat;
use culprit_model::workload::{PlanVariant, QueryCosts, QueryStat, StatementTemporaryWork, Workload};
use culprit_model::{CheckPlans, FindingId, Profile, ServerInfo, SnapshotBase};

use crate::regression::PlanVariantTiming;

/// Access the portable finding facts carried by a finding.
pub trait PortableFacts {
    fn portable(&self) -> &FindingFacts;
    fn portable_mut(&mut self) -> &mut FindingFacts;
}

impl PortableFacts for FindingFacts {
    fn portable(&self) -> &FindingFacts {
        self
    }

    fn portable_mut(&mut self) -> &mut FindingFacts {
        self
    }
}

/// A finding whose portable fields and facts can be read and updated in place by refinement.
pub trait RefinableFinding: Clone {
    type Facts: PortableFacts;

    fn finding(&self) -> &Finding<Self::Facts>;
    fn finding_mut(&mut self) -> &mut Finding<Self::Facts>;

    fn facts(&self) -> &FindingFacts {
        self.finding().facts.portable()
    }

    fn facts_mut(&mut self) -> &mut FindingFacts {
        self.finding_mut().facts.portable_mut()
    }
}

impl RefinableFinding for Finding<FindingFacts> {
    type Facts = FindingFacts;

    fn finding(&self) -> &Finding<Self::Facts> {
        self
    }

    fn finding_mut(&mut self) -> &mut Finding<Self::Facts> {
        self
    }
}

/// A query plan value that can expose its admitted portable plan to refinement.
pub trait RefinePlan {
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan>;
}

impl RefinePlan for PortablePlan {
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan> {
        plans?.roster().resolve(&self.engine).ok()?;
        Some(self)
    }
}

impl<F: NativePlanFacts> RefinePlan for PlanWire<F> {
    fn admitted_portable(&self, plans: Option<CheckPlans<'_>>) -> Option<&PortablePlan> {
        plans?.plan_view(self).ok().flatten().map(|view| view.wire().portable())
    }
}

pub(crate) fn admitted_query_plan<'a, P: RefinePlan, C, V, W, T>(
    q: &'a QueryStat<P, C, V, W, T>,
    plans: Option<CheckPlans<'_>>,
) -> Option<&'a PortablePlan> {
    q.plan.as_ref()?.admitted_portable(plans)
}

pub(crate) fn write_targets_portable<'g, P, C, V, W, T>(
    q: &QueryStat<P, C, V, W, T>,
    plan: Option<&PortablePlan>,
    grammar: impl FnOnce() -> &'g GrammarProfile,
) -> Vec<String> {
    let modified: Vec<String> = plan
        .into_iter()
        .flat_map(|p| p.nodes())
        .filter(|n| n.kind == NodeKind::Modify)
        .filter_map(|n| n.object.clone())
        .collect();
    if !modified.is_empty() {
        return modified;
    }
    write_target_in(&q.text, grammar()).into_iter().collect()
}

pub(crate) fn writes_table_portable<P: RefinePlan, C, V, W, T>(
    q: &QueryStat<P, C, V, W, T>,
    plans: Option<CheckPlans<'_>>,
    grammar: &GrammarProfile,
    schema: &str,
    table: &str,
) -> bool {
    let plan = admitted_query_plan(q, plans);
    write_targets_portable(q, plan, || grammar).iter().any(|o| names_table(o, schema, table))
}

/// Table catalog fields read by portable refinement rules.
pub trait RefineTable {
    fn schema(&self) -> &str;
    fn name(&self) -> &str;
    fn rows(&self) -> Option<f64>;
    fn dead_rows(&self) -> Option<f64>;
    fn updates(&self) -> Option<f64>;
    fn hot_updates(&self) -> Option<f64>;

    fn qualified(&self) -> String {
        format!("{}.{}", self.schema(), self.name())
    }
}

impl RefineTable for TableStat {
    fn schema(&self) -> &str {
        &self.schema
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn rows(&self) -> Option<f64> {
        self.rows
    }

    fn dead_rows(&self) -> Option<f64> {
        self.dead_rows
    }

    fn updates(&self) -> Option<f64> {
        self.updates
    }

    fn hot_updates(&self) -> Option<f64> {
        self.storage.as_ref().and_then(|storage| storage.hot_updates)
    }
}

/// Write-log bytes read from statement costs during write-attribution refinement.
pub trait RefineQueryCosts {
    fn log_bytes(&self) -> Option<f64>;
}

impl RefineQueryCosts for QueryCosts {
    fn log_bytes(&self) -> Option<f64> {
        self.log_bytes
    }
}

/// Plan variant timing and read metrics used by query refinement.
pub trait RefinePlanVariant: PlanVariantTiming {
    fn logical_reads(&self) -> Option<f64>;
}

impl RefinePlanVariant for PlanVariant {
    fn logical_reads(&self) -> Option<f64> {
        self.logical_reads
    }
}

/// Positive native retention proof for a replication slot uniquely holding back a complete cleanup horizon.
#[derive(Clone, Debug, PartialEq)]
pub struct RetentionSlotProof {
    pub key: String,
    pub horizon: CleanupHorizon,
    pub name: String,
    pub transactions: f64,
}

/// Typed proofs supplied by the host for refinement rules that cross native and portable boundaries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RefinementInputs {
    /// Positive retention correlation: replication slots uniquely holding back a complete cleanup horizon.
    pub retention_slots: Vec<RetentionSlotProof>,
    /// HOT-update populations: lowercased `schema.table` -> non-HOT (`updates - hot_updates`) counts.
    pub cold_updates: BTreeMap<String, f64>,
    /// Installed-recommendation match: whether native tuning advice qualifies against the active workload population.
    pub matched_tuning_population: bool,
}

impl RefinementInputs {
    /// Compute non-HOT update populations (`updates - hot_updates`) from catalog table statistics.
    pub fn cold_updates_from_tables<Tb: RefineTable>(tables: &[Tb]) -> BTreeMap<String, f64> {
        let mut seen = BTreeSet::new();
        let mut out = BTreeMap::new();
        for table in tables {
            let key = table.qualified().to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(cold) = table.updates().zip(table.hot_updates()).map(|(updates, hot)| updates - hot) {
                out.insert(key, cold);
            }
        }
        out
    }

    /// Build portable refinement inputs directly from a `SnapshotBase`.
    pub fn from_base(base: &SnapshotBase) -> Self {
        Self {
            retention_slots: Vec::new(),
            cold_updates: Self::cold_updates_from_tables(&base.fields().tables),
            matched_tuning_population: false,
        }
    }
}

/// Borrowed snapshot data read by portable refinement rules.
pub struct RefineSnapshot<
    'a,
    P: RefinePlan = PortablePlan,
    C = QueryCosts,
    V = PlanVariant,
    W = WaitStat,
    T = StatementTemporaryWork,
    Tb: RefineTable = TableStat,
> {
    pub server: &'a ServerInfo,
    pub tables: &'a [Tb],
    pub columns: &'a [ColumnInfo],
    pub sizes_before: Option<&'a SizeBaseline>,
    pub taken_at: &'a str,
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
    pub workload_absence_problem: bool,
}

impl<'a> RefineSnapshot<'a> {
    /// Borrow portable refinement fields from an admitted `SnapshotBase`.
    pub fn from_base(base: &'a SnapshotBase) -> Self {
        let fields = base.fields();
        Self {
            server: &fields.server,
            tables: &fields.tables,
            columns: &fields.columns,
            sizes_before: fields.sizes_before.as_ref(),
            taken_at: fields.taken_at.as_str(),
            workload: fields.workload.as_ref(),
            workload_absence_problem: workload_absence_problem(base).is_some(),
        }
    }
}

impl<'a, P: RefinePlan, C, V, W, T, Tb: RefineTable> RefineSnapshot<'a, P, C, V, W, T, Tb> {
    pub fn queries(&self) -> &'a [QueryStat<P, C, V, W, T>] {
        self.workload.map_or(&[], |workload| workload.queries.as_slice())
    }
}

/// Optional host hooks keeping engine-owned thresholds and callbacks outside the portable check crate.
pub struct RefineHost<'a, F> {
    /// Minimum dead-row share relative to bloat share for dead rows to explain bloat.
    pub dead_explains_bloat: f64,
    /// Predicate recognizing server monitoring and catalog statements.
    pub is_monitoring_text: fn(&str) -> bool,
    /// Build a short human statement handle from statement text.
    pub statement_handle: fn(&str) -> Handle,
    /// Re-run plan insights on a subset of query IDs when an automatic-index finding splits.
    pub rebuild_plan_insights: Option<&'a dyn Fn(&[String], &FindingId) -> Option<F>>,
    /// Restate a heavy-query title with absolute cost in place of its time share.
    pub title_with_cost: Option<&'a dyn Fn(&str, f64, &str) -> Option<String>>,
}

impl<F> RefineHost<'_, F> {
    /// Pure portable defaults without Core callbacks.
    pub fn portable() -> Self {
        Self {
            dead_explains_bloat: 0.9,
            is_monitoring_text: |_| false,
            statement_handle: statement_handle_of,
            rebuild_plan_insights: None,
            title_with_cost: None,
        }
    }
}

/// Complete borrowed execution context for one refinement pass.
pub struct RefineContext<
    'a,
    F,
    P: RefinePlan = PortablePlan,
    C = QueryCosts,
    V = PlanVariant,
    W = WaitStat,
    T = StatementTemporaryWork,
    Tb: RefineTable = TableStat,
> {
    pub snapshot: RefineSnapshot<'a, P, C, V, W, T, Tb>,
    pub profile: &'static Profile,
    pub plans: Option<CheckPlans<'a>>,
    pub inputs: &'a RefinementInputs,
    pub host: RefineHost<'a, F>,
}

impl<'a, F> RefineContext<'a, F> {
    pub fn from_base(
        base: &'a SnapshotBase,
        profile: &'static Profile,
        plans: Option<CheckPlans<'a>>,
        inputs: &'a RefinementInputs,
    ) -> Self {
        Self { snapshot: RefineSnapshot::from_base(base), profile, plans, inputs, host: RefineHost::portable() }
    }
}

impl<F, P: RefinePlan, C, V, W, T, Tb: RefineTable> RefineContext<'_, F, P, C, V, W, T, Tb> {
    pub(crate) fn query_handle_of(&self, q: &QueryStat<P, C, V, W, T>) -> Handle {
        (self.host.statement_handle)(&q.text)
    }

    pub(crate) fn query_handle(&self, q: &QueryStat<P, C, V, W, T>) -> String {
        self.query_handle_of(q).words()
    }
}

/// Every built-in refinement rule, in canonical pipeline order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefinePolicy {
    Indexes(indexes::Policy),
    Coverage(coverage::Policy),
    Queries(queries::Policy),
    Writes(writes::Policy),
    Maintenance(maintenance::Policy),
    Lifecycle(lifecycle::Policy),
    Presentation(presentation::Policy),
}

/// Built-in refinement policies in the exact order the pipeline runs them.
pub const BUILTIN_POLICIES: &[RefinePolicy] = &[
    // One cause, one finding.
    RefinePolicy::Indexes(indexes::Policy::MissingScan),
    RefinePolicy::Indexes(indexes::Policy::PlanRequest),
    RefinePolicy::Coverage(coverage::Policy::Rewrite),
    RefinePolicy::Coverage(coverage::Policy::SpillSort),
    RefinePolicy::Coverage(coverage::Policy::ForeignKey),
    RefinePolicy::Indexes(indexes::Policy::AutomaticForeignKey),
    RefinePolicy::Indexes(indexes::Policy::Histogram),
    RefinePolicy::Coverage(coverage::Policy::Regression),
    RefinePolicy::Queries(queries::Policy::PlanStory),
    RefinePolicy::Queries(queries::Policy::ScanRegression),
    RefinePolicy::Writes(writes::Policy::DeadRows),
    RefinePolicy::Writes(writes::Policy::ColdUpdates),
    RefinePolicy::Writes(writes::Policy::LargeValues),
    RefinePolicy::Maintenance(maintenance::Policy::Compiles),
    RefinePolicy::Maintenance(maintenance::Policy::Statistics),
    RefinePolicy::Maintenance(maintenance::Policy::Slot),
    RefinePolicy::Coverage(coverage::Policy::Heavy),
    // Statements whose cost is behind them.
    RefinePolicy::Lifecycle(lifecycle::Policy::Stopped),
    RefinePolicy::Lifecycle(lifecycle::Policy::Creation),
    RefinePolicy::Lifecycle(lifecycle::Policy::Once),
    RefinePolicy::Lifecycle(lifecycle::Policy::Gone),
    RefinePolicy::Lifecycle(lifecycle::Policy::Verification),
    RefinePolicy::Lifecycle(lifecycle::Policy::IndexWork),
    RefinePolicy::Presentation(presentation::Policy::AbsoluteCost),
    // Wording.
    RefinePolicy::Presentation(presentation::Policy::Names),
    RefinePolicy::Presentation(presentation::Policy::Caveats),
];

impl RefinePolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Indexes(policy) => policy.label(),
            Self::Coverage(policy) => policy.label(),
            Self::Queries(policy) => policy.label(),
            Self::Writes(policy) => policy.label(),
            Self::Maintenance(policy) => policy.label(),
            Self::Lifecycle(policy) => policy.label(),
            Self::Presentation(policy) => policy.label(),
        }
    }

    pub fn apply<F, P, C, V, W, T, Tb>(
        self,
        cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
        findings: &mut Vec<F>,
    ) -> Vec<RefinementDecision>
    where
        F: RefinableFinding,
        P: RefinePlan,
        C: RefineQueryCosts,
        V: RefinePlanVariant,
        Tb: RefineTable,
    {
        match self {
            Self::Indexes(policy) => indexes::apply(policy, cx, findings),
            Self::Coverage(policy) => coverage::apply(policy, cx, findings),
            Self::Queries(policy) => queries::apply(policy, cx, findings),
            Self::Writes(policy) => writes::apply(policy, cx, findings),
            Self::Maintenance(policy) => maintenance::apply(policy, cx, findings),
            Self::Lifecycle(policy) => lifecycle::apply(policy, cx, findings),
            Self::Presentation(policy) => presentation::apply(policy, cx, findings),
        }
    }
}

/// Run every built-in refinement policy in canonical order and return the full trace.
pub fn refine_all<F, P, C, V, W, T, Tb>(
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision>
where
    F: RefinableFinding,
    P: RefinePlan,
    C: RefineQueryCosts,
    V: RefinePlanVariant,
    Tb: RefineTable,
{
    let mut trace = Vec::new();
    for &policy in BUILTIN_POLICIES {
        trace.extend(policy.apply(cx, findings));
    }
    trace
}

/// Findings that do not explain elapsed time: observed runtime differences measure statement populations without
/// establishing their cause, and native spill warnings establish resource work without measuring its delay. An
/// optimizer guess, estimated index benefit or forced-plan inventory also cannot explain a heavy query away.
/// Native plan recommendations retain their independently evidenced regression or forced-plan scan.
pub(crate) fn does_not_explain_elapsed_time<F: RefinableFinding>(matched_tuning_population: bool, f: &F) -> bool {
    let facts = f.facts();
    facts.runtime_variation.is_some()
        || facts.cause == Some(FindingCause::Spill)
        || matches!(facts.refine_role, Some(FindingRole::MissingHistogram | FindingRole::StaleStats))
        || (facts.refine_role == Some(FindingRole::TuningAdvice)
            && (!matched_tuning_population
                || (facts.recommended_plan.is_none() && facts.cause != Some(FindingCause::ForcedPlanScan))))
}

/// Strip a leading bracketed database qualifier (`[shop_db].[dbo].[orders].[email]` → `[dbo].[orders].[email]`)
/// from display prose while leaving fix scripts untouched.
pub fn without_database(text: &str, database: &str) -> String {
    if database.is_empty() {
        return text.to_string();
    }
    let prefix = format!("[{}].[", database.replace(']', "]]"));
    text.replace(&prefix, "[")
}

pub(crate) fn table_leaf(name: &str) -> String {
    name.rsplit('.').next().unwrap_or(name).trim_matches(['[', ']', '"', '`']).to_ascii_lowercase()
}

/// A query that stopped running long before the window ended was most likely changed or fixed by a deploy.
pub fn query_stopped<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> Option<(f64, String)> {
    let workload = workload?;
    culprit_check_kit::evidence::query_stopped(workload, q, !workload_absence_problem)
        .map(|(silence, last)| (silence, last.to_owned()))
}

/// Whether every statement in `queries` stopped running.
pub fn all_stopped<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    queries: &[&QueryStat<P, C, V, W, T>],
) -> bool {
    !queries.is_empty() && queries.iter().all(|q| query_stopped(workload, workload_absence_problem, q).is_some())
}

/// Silence of 20 typical intervals (at least an hour) before the window ends, out of the query's own rhythm.
pub fn query_quiet<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> Option<(f64, String)> {
    const QUIET_INTERVALS: f64 = 20.0;
    const MIN_QUIET_SECONDS: f64 = 3600.0;
    // A day and a bit: long enough that a nightly job would have come back.
    const DAILY_SECONDS: f64 = 26.0 * 3600.0;
    // One run has no rhythm to stop: that's `ran_once`, not a deploy. A slow-only log keeps only slow runs.
    if ran_once(q) || slow_log_only(workload) || workload_absence_problem {
        return None;
    }
    let workload = workload?;
    let end = workload.window_end.as_deref().and_then(parse_epoch_seconds)?;
    let span = workload.measurement_hours()? * 3600.0;
    let window_start = end - span;
    let last_text = q.last_seen.clone()?;
    let last = parse_epoch_seconds(&last_text)?;
    let first = q.first_seen.as_deref().and_then(parse_epoch_seconds).unwrap_or(window_start);
    let interval = (last - first).max(1.0) / q.executions.max(1.0);
    let silence = end - last;
    if silence < (interval * QUIET_INTERVALS).max(MIN_QUIET_SECONDS) {
        return None;
    }
    let bucket = workload
        .timeline
        .as_ref()
        .and_then(|t| Some(parse_epoch_seconds(t.starts.get(1)?)? - parse_epoch_seconds(t.starts.first()?)?))
        .unwrap_or(900.0);
    let began_inside = first - window_start > bucket.max(900.0);
    if began_inside && (last - first) < span * 0.5 && silence < DAILY_SECONDS {
        return None;
    }
    if let Some(gap) = longest_return(q, workload)
        && silence <= gap
    {
        return None;
    }
    Some((silence, last_text))
}

/// Once `q` stopped, the statement still running that writes the same table with the same verb and did not begin
/// earlier than `q`; the one that runs most.
pub fn query_successor_in<'a, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'a, P, C, V, W, T, Tb>,
    q: &QueryStat<P, C, V, W, T>,
    profile: &Profile,
    plans: Option<CheckPlans<'_>>,
    is_monitoring_text: fn(&str) -> bool,
) -> Option<&'a QueryStat<P, C, V, W, T>> {
    let grammar = profile.grammar();
    let plan = admitted_query_plan(q, plans);
    let table = write_targets_portable(q, plan, || grammar)
        .into_iter()
        .find_map(|o| snapshot.tables.iter().find(|t| names_table(&o, t.schema(), t.name())))?;
    let verb = first_verb(main_statement(&q.text)).map(|(_, v)| v)?;
    app_queries_with_profile(snapshot.queries(), profile, is_monitoring_text)
        .filter(|o| {
            o.id != q.id
                && o.executions > 0.0
                && !query_is_history(snapshot.workload, snapshot.workload_absence_problem, o)
        })
        .filter(|o| first_verb(main_statement(&o.text)).is_some_and(|(_, v)| v == verb))
        .filter(|o| writes_table_portable(o, plans, grammar, table.schema(), table.name()))
        .filter(|o| match (o.first_seen.as_deref(), q.first_seen.as_deref()) {
            (Some(theirs), Some(ours)) => {
                parse_epoch_seconds(theirs).zip(parse_epoch_seconds(ours)).is_none_or(|(a, b)| a >= b)
            }
            _ => true,
        })
        .max_by(|a, b| a.executions.total_cmp(&b.executions))
}

/// A statement seen once in the window.
pub fn ran_once<P, C, V, W, T>(query: &QueryStat<P, C, V, W, T>) -> bool {
    kit_ran_once(query)
}

/// Whether a statement's cost is behind it: it stopped running, or it ran once.
pub fn query_is_history<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    workload_absence_problem: bool,
    q: &QueryStat<P, C, V, W, T>,
) -> bool {
    ran_once(q) || query_stopped(workload, workload_absence_problem, q).is_some()
}

/// The longest stretch of empty timeline buckets the query came back after, widened by the two partial buckets around
/// it. `None` when it never paused for a whole bucket.
pub fn longest_return<P, C, V, W, T>(q: &QueryStat<P, C, V, W, T>, workload: &Workload<P, C, V, W, T>) -> Option<f64> {
    let trend = q.trend.as_ref()?;
    let timeline = workload.timeline.as_ref()?;
    let at = |i: usize| timeline.starts.get(i).and_then(|s| parse_epoch_seconds(s));
    let width = at(1)? - at(0)?;
    let mut last_active = None;
    let mut longest_empty = 0;
    for (i, sample) in trend.executions.iter().enumerate() {
        match sample {
            Some(runs) if *runs > 0.0 => {
                if let Some(last) = last_active {
                    longest_empty = longest_empty.max(i - last - 1);
                }
                last_active = Some(i);
            }
            None => last_active = None,
            _ => {}
        }
    }
    (longest_empty > 0).then(|| (longest_empty + 2) as f64 * width)
}

/// A finding is about queries when its subject is one or its check declares statement dependence.
pub(crate) fn about_queries<F: RefinableFinding>(f: &F) -> bool {
    let finding = f.finding();
    !finding.queries.is_empty()
        && match f.facts().workload_dependency {
            Some(WorkloadDependency::CurrentStatements) => true,
            Some(WorkloadDependency::Independent) => false,
            None => finding.subject.kind == SubjectKind::Query,
        }
}

/// Whether fix SQL creates something in the database (an index or statistics, not an event watch or setting).
pub fn creates_something_for<F: RefinableFinding>(f: &F) -> bool {
    if let Some(kind) = f.facts().fix_kind {
        return matches!(kind, FixActionKind::CreateIndex | FixActionKind::AlterIndex);
    }
    f.finding().fix.as_ref().and_then(|fix| fix.sql.as_deref()).is_some_and(creates_something)
}

pub fn creates_something(sql: &str) -> bool {
    let text: Vec<&str> = sql.lines().map(|line| line.split("--").next().unwrap_or("")).collect();
    let words: Vec<String> = text.join(" ").split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
    words.windows(2).any(|w| match (w[0].as_str(), w[1].as_str()) {
        ("create", next) => next != "event",
        ("alter", "table") | ("alter", "index") => {
            words.iter().any(|w| w == "add" || w == "rebuild" || w.starts_with("include"))
        }
        _ => false,
    })
}

/// Whether a statement's last run is only the oldest of Culprit's scans that tracked it.
pub fn last_ran_by_first_scan<P, C, V, W, T>(workload: &Workload<P, C, V, W, T>, last: &str) -> bool {
    let first = workload.timeline.as_ref().and_then(|t| t.starts.first()).and_then(|s| parse_epoch_seconds(s));
    !workload.is_windowed()
        && first.zip(parse_epoch_seconds(last)).is_some_and(|(first, last)| (first - last).abs() < 1.0)
}

/// Whether the index a missing-index request creates (`missing_keys`, in its DDL's order) serves a scan filtering on
/// `scan_keys`: the index leads with a column the scan filters on.
pub fn missing_index_serves_scan(missing_keys: &[String], scan_keys: &[String]) -> bool {
    missing_keys.first().is_some_and(|lead| scan_keys.iter().any(|k| k.eq_ignore_ascii_case(lead)))
}

/// A finding's affected table, even when its displayed subject is a particular index.
pub(crate) fn finding_table<F: RefinableFinding>(f: &F) -> String {
    f.facts().table.as_deref().unwrap_or(&f.finding().subject.name).to_ascii_lowercase()
}

/// A finding's share of database time when it matches the share of the statements it lists.
pub(crate) fn share_of_listed<F, P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>, f: &F) -> Option<f64>
where
    F: RefinableFinding,
{
    let f = f.finding();
    let workload = workload?;
    let share = f.impact.db_time_share?;
    let listed: Vec<&QueryStat<P, C, V, W, T>> =
        f.queries.iter().map(|r| workload.query(&r.id)).collect::<Option<_>>()?;
    let theirs = query_impact(workload, &listed)?.share;
    ((theirs - share).abs() <= 0.0005).then_some(share)
}

/// The position of the finding that establishes `cause` on `table` (`schema.table`, lowercased).
pub(crate) fn position_on<F: RefinableFinding>(findings: &[F], cause: FindingCause, table: &str) -> Option<usize> {
    findings.iter().position(|f| f.facts().cause == Some(cause) && finding_table(f) == table)
}

pub(crate) fn leaf(table: &str) -> &str {
    table.rsplit('.').next().unwrap_or(table)
}

/// Whether a table the statements behind a finding read is absent from the catalog and every linked statement is history.
pub(crate) fn table_gone<P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    table: &str,
    statements: &[&QueryStat<P, C, V, W, T>],
) -> bool {
    !snapshot.tables.is_empty()
        && !snapshot.tables.iter().any(|t| t.name().eq_ignore_ascii_case(table))
        && !statements.is_empty()
        && statements.iter().all(|q| query_is_history(snapshot.workload, snapshot.workload_absence_problem, q))
}

#[cfg(test)]
mod tests {
    use super::{creates_something, missing_index_serves_scan, table_leaf, without_database};

    #[test]
    fn prose_names_lose_the_database() {
        assert_eq!(
            without_database("CONVERT_IMPLICIT(nvarchar(200),[shop_db].[dbo].[customers].[email],0)", "shop_db"),
            "CONVERT_IMPLICIT(nvarchar(200),[dbo].[customers].[email],0)"
        );
        assert_eq!(without_database("[other].[dbo].[t]", "shop_db"), "[other].[dbo].[t]");
    }

    #[test]
    fn creates_something_distinguishes_ddl_from_event_sessions_and_settings() {
        assert!(creates_something("CREATE INDEX ix_a ON shop.orders (id);"));
        assert!(creates_something("ALTER TABLE shop.orders ADD CONSTRAINT uq UNIQUE (code);"));
        assert!(!creates_something("CREATE EVENT SESSION trace_me ON SERVER ADD EVENT x;"));
        assert!(!creates_something("SET lock_timeout = '2s';"));
    }

    #[test]
    fn missing_index_serves_scan_checks_leading_key_case_insensitively() {
        assert!(missing_index_serves_scan(&["Status".into(), "CreatedAt".into()], &["status".into()]));
        assert!(!missing_index_serves_scan(&["customer_id".into(), "status".into()], &["status".into()]));
        assert_eq!(table_leaf(r#""shop"."Orders""#), "orders");
    }
}
