//! Evaluate the optimizer's recorded index requests against the admitted scan.
use crate::MssqlCheck;
use crate::included_columns::LargeIncludes;
use crate::optimizer_requests::{Candidate, observations::OptimizerInputs};
use crate::workload_advice::TuningAdvice;
use assessment::{Assessment, Omissions, trim_includes};
use culprit_check_kit::IndexTarget;
use culprit_check_kit::counter_period::CounterWindow;
use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_check_kit::evidence::{all_stopped, complete_workload, requirements::Requirement, silent_long_enough};
use culprit_check_kit::index_findings::write_cost::IndexWriteCost;
use culprit_check_kit::index_findings::{IndexCase, IndexDecision, IndexMetric, measured_table_writes};
use culprit_check_kit::index_remedy::IndexFix;
use culprit_check_kit::settings::table_counter_hours;
use culprit_check_kit::workload_finding::QueryImpact;
use culprit_check_kit::{Applicability, CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words};
use culprit_model::catalog::{IndexStat, MissingIndex, TableStat};
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingRole, IndexAdviceRole, NothingToCheck,
    QueryRef, Subject, SubjectKind, WorkloadDependency,
};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    Capability, EngineRefusal, Fix, ResolvedServer, Result, Severity, SnapshotBase, SnapshotBaseFields, Unit,
    UtcInstant, format, key, t,
};
use std::sync::{Arc, LazyLock};

const DAYS_WITHOUT_WORKLOAD: f64 = 7.0;
const SCAN_ROWS: f64 = culprit_model::plan::SCAN_ROWS;
const MEASURED_READS: f64 = 100.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(
        MssqlCheck::MissingIndex,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::Source(crate::read_sources::catalog::MISSING_INDEXES.id)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.missing_index.info.title"),
            description: culprit_model::t!("check.missing_index.info.description"),
        },
    );
    decl.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    decl.capabilities = &[Capability::MissingIndexes];
    decl.refine_role = Some(FindingRole::MissingIndex);
    decl.index_advice = Some(IndexAdviceRole::Add);
    decl.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    decl
});

pub(crate) mod advisor;
pub(crate) mod assessment;

pub struct OptimizerIndexes<'a> {
    inputs: Arc<OptimizerInputs<'a>>,
    server: ResolvedServer<'a>,
    policies: &'a AnalysisPolicies,
}

impl<'a> OptimizerIndexes<'a> {
    pub fn bind(inputs: Arc<OptimizerInputs<'a>>, server: ResolvedServer<'a>, policies: &'a AnalysisPolicies) -> Self {
        Self { inputs, server, policies }
    }
}

impl<'a> Diagnosis for OptimizerIndexes<'a> {
    type Case<'s> = IndexCase<IndexRequest<'a>>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let recorded = self.inputs.recorded(scan)?;
        if self.server.engine().id() != scan.engine().id() || self.server.wire().database != scan.server().database {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let base = self.inputs.catalog.base();
        if self.inputs.candidates.is_empty() {
            return Ok(Vec::new());
        }
        let workload = self.inputs.asking();
        Ok(self
            .inputs
            .candidates
            .iter()
            .filter_map(|candidate| {
                let table = base.table(&candidate.schema, &candidate.table)?;
                let linked = workload.asking(candidate);
                Some(decision(decide(&self.inputs, table, recorded.tuning, candidate.clone(), linked), Some(table)))
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let fields = self.inputs.catalog.base().fields();
        let (workload, taken_at) = (fields.workload.as_ref(), fields.taken_at.as_str());
        let uptime_hours = fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours);
        // The requests have counters of their own. They can be younger than those of the table, but never older than the
        // server.
        let profile = self.server.engine().spec();
        let window = CounterWindow::observed(&fields.server, workload, uptime_hours, taken_at, profile);
        let context = |c: &Candidate| {
            let table = self.inputs.catalog.base().table(&c.schema, &c.table);
            RequestWords { workload, taken_at, window: window.of_table(table, taken_at) }
        };
        case.words(|value| match value {
            IndexRequest::Literal(literal) => {
                let sql = literal.miss.statement(&literal.remainder, self.server, self.policies);
                let cost =
                    sql.as_ref().and_then(|_| self.inputs.catalog.write_cost(&literal.c.schema, &literal.c.table));
                literal_words(literal, &context(&literal.c), sql, cost.as_ref().map(IndexWriteCost::for_new_index))
            }
            IndexRequest::Request(request) => {
                let fix = matches!(request.shape, Shape::Advice(_))
                    .then(|| self.inputs.catalog.remedy(request.c.shape(), &request.linked, self.policies));
                request_words(request, &context(&request.c), fix)
            }
        })
    }
}

culprit_check_kit::diagnose!(OptimizerIndexes<'_>);

/// The literal, remainder and SQL writer must all refer to the exact definition that qualified.
pub struct FilteredIndex<'a> {
    index: &'a IndexStat,
    table_kind: Option<&'a str>,
    pub conditions: Vec<(String, String)>,
    pub keys: Vec<String>,
    pub missing_range: Vec<String>,
}
enum Remainder {
    /// The index serves it all.
    Nothing,
    /// The index with these columns included: it has the keys, and reads them from the table for each row it finds.
    Include(Vec<String>),
    /// An index on these keys and included columns, filtered like the existing one: it has no key for the range.
    Index { keys: Vec<String>, include: Vec<String> },
}

/// Each condition is a sentence of its own, so that a shared copy keeps the column and hides the value, also in a list.
fn condition_literals(conditions: &[(String, String)]) -> String {
    let condition = |(column, value): &(String, String)| {
        t!("check.missing_index.condition", expression = format!("{column} = {value}"))
    };
    format::list(&conditions.iter().map(condition).collect::<Vec<_>>())
}

impl<'a> FilteredIndex<'a> {
    /// SQL Server needs the literal in a filtered index's predicate. A parameter
    /// that might hold any value cannot establish the same condition.
    pub fn for_request<P, C, V, W>(
        candidate: &Candidate,
        indexes: impl Iterator<Item = &'a IndexStat>,
        table_kind: Option<&'a str>,
        linked: &[&QueryStat<P, C, V, W>],
    ) -> Option<Self> {
        if linked.is_empty() {
            return None;
        }
        indexes.filter(|index| !index.is_disabled && candidate.shape().targets(&index.schema, &index.table)).find_map(
            |index| {
                let conditions = culprit_check_kit::index_filter::captured_equalities(
                    index.filter_facts.as_ref(),
                    index.filter.as_deref(),
                )?;
                let (keys, missing_range) = candidate
                    .parameterized_keys(&conditions, || index.key_names().into_iter().map(str::to_owned).collect())?;
                // This advice names every linked query, so each must pass the complete predicate.
                if !linked
                    .iter()
                    .all(|query| crate::index_filter::parameterizes(&query.text, &candidate.table, &conditions))
                {
                    return None;
                }
                Some(Self { index, table_kind, conditions, keys, missing_range })
            },
        )
    }

    fn statement(
        &self,
        remainder: &Remainder,
        server: ResolvedServer<'_>,
        policies: &AnalysisPolicies,
    ) -> Option<culprit_model::SuggestedSql> {
        let index = self.index;
        match remainder {
            Remainder::Nothing => None,
            Remainder::Include(columns) => {
                policies.modify_existing_index(server.wire(), server.engine(), index, columns).into_fix().sql
            }
            Remainder::Index { keys, include } => {
                let (schema, table) = (&index.schema, &index.table);
                let target = IndexTarget { schema, table, kind: self.table_kind, partitions: Vec::new() };
                target.create(server, keys, include, Some(index.filter.as_deref()?)).map(Into::into)
            }
        }
    }

    fn columns(&self) -> Vec<String> {
        self.conditions.iter().map(|(column, _)| column.clone()).collect()
    }

    /// The filter as people write it: "is_deleted = 0".
    fn literals(&self) -> String {
        condition_literals(&self.conditions)
    }

    fn equality(&self) -> &[String] {
        &self.keys[..self.keys.len() - self.missing_range.len()]
    }

    /// What's left of the request once the queries use the literal, given the columns it should include (`include`,
    /// already trimmed of large and surplus ones).
    fn remainder(&self, include: &[String]) -> Remainder {
        remaining_columns(
            &self.conditions,
            &self.keys,
            &self.missing_range,
            &self.index.key_names(),
            &self.index.include,
            include,
        )
    }
}

fn remaining_columns(
    conditions: &[(String, String)],
    keys: &[String],
    missing_range: &[String],
    existing_keys: &[&str],
    existing_includes: &[String],
    include: &[String],
) -> Remainder {
    let filtered = |c: &String| conditions.iter().any(|(column, _)| column.eq_ignore_ascii_case(c));
    if !missing_range.is_empty() {
        let include = include
            .iter()
            .filter(|c| !filtered(c) && !keys.iter().any(|k| k.eq_ignore_ascii_case(c)))
            .cloned()
            .collect();
        return Remainder::Index { keys: keys.to_vec(), include };
    }
    let has = |c: &String| {
        existing_keys.iter().any(|k| k.eq_ignore_ascii_case(c))
            || existing_includes.iter().any(|i| i.eq_ignore_ascii_case(c))
    };
    let missing: Vec<String> = include.iter().filter(|c| !filtered(c) && !has(c)).cloned().collect();
    if missing.is_empty() { Remainder::Nothing } else { Remainder::Include(missing) }
}

/// What the missing-index check concludes about one of the optimizer's requests (merged with those it serves).
pub enum IndexRequest<'s> {
    /// A filtered index serves it once the queries write its filter's literal.
    Literal(LiteralFilter<'s>),
    Request(Request<'s>),
}

/// An optimizer request, and what its finding concludes.
pub struct Request<'s> {
    c: Candidate,
    /// The window's queries that asked for it.
    linked: Vec<&'s QueryStat>,
    rows: Option<f64>,
    /// When the optimizer last asked for it, where that is before the window.
    asked: Option<LastAsked>,
    /// The statements behind it stopped (or the requests did): told in the past.
    history: bool,
    /// The linked queries' share of database time.
    impact: Option<QueryImpact>,
    /// Azure SQL's automatic tuning recommends the same index, with its score.
    azure: Option<Option<f64>>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
    /// Where it isn't advice: history, or context.
    actionability: Option<Actionability>,
    inactive: bool,
    last_seen: Option<UtcInstant>,
    shape: Shape<'s>,
}

/// What a request's finding advises.
enum Shape<'s> {
    /// The table is too small for an index to pay.
    TooSmall(TooSmall<'s>),
    /// Asked for only before the window: context, not advice.
    Previous,
    /// The statements that wanted it stopped running: nothing to create unless they come back, and the writes an index
    /// would add to.
    Stopped { writes: Option<(f64, f64)> },
    /// An index to create, widen or check: the included columns left out for their size, and how many more the
    /// optimizer suggested than an index should carry.
    Advice(Omissions),
}

/// The most hours for which the optimizer can have counted the requests for an index on this table.
fn counter_hours(fields: &SnapshotBaseFields, table: &TableStat) -> Option<f64> {
    let uptime_hours = fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours);
    table_counter_hours(Some(table), uptime_hours, fields.taken_at.as_str())
}

fn decide<'s>(
    inputs: &OptimizerInputs<'s>,
    table: &'s TableStat,
    tuning: Option<&TuningAdvice>,
    mut c: Candidate,
    linked: Vec<&'s QueryStat>,
) -> IndexRequest<'s> {
    let base = inputs.catalog.base();
    let trim = |candidate: &mut Candidate| trim_includes(candidate, &base.fields().columns, table);
    if let Some(miss) = FilteredIndex::for_request(&c, base.fields().indexes.iter(), table.kind.as_deref(), &linked) {
        let omissions = trim(&mut c);
        return IndexRequest::Literal(literal_filter(c, linked, miss, omissions.large));
    }
    let rows = table.rows;
    let lookups = c.lookups();
    // Asked for only before the window: history once that is a day back, otherwise said and kept active.
    let asked = wanted_before_window(base, &inputs.requests, &c);
    // Asked for by statements that all stopped running: told in the past, as refine then marks it.
    let all_stopped = base.fields().workload.as_ref().is_some_and(|workload| {
        let complete = complete_workload(workload, &base.fields().sources);
        all_stopped(workload, &linked, complete)
    });
    let history = all_stopped || asked.as_ref().is_some_and(LastAsked::stopped);
    let assessment =
        Assessment::measure(&c, base.fields().workload.as_ref(), &linked, counter_hours(base.fields(), table), tuning);
    let small = assessment.too_small(rows);
    let Assessment { impact, mut severity, azure } = assessment;
    let (mut score, mut confidence) = match &impact {
        Some(impact) => {
            // What the index saves is the queries' time times the optimizer's estimate of the gain: 11% of a query at
            // 0.01% of database time is nothing to rank or raise above Low.
            let gain = c.improvement();
            // How sure, not how much (the severity says that): the optimizer's estimate is a share of what its
            // queries read. Where their runs measured real reading ([`MEASURED_READS`] pages a run) of a table of
            // SCAN_ROWS rows or more, a large gain is certain; on a small table, or runs that read a few pages, a
            // large share of very little is a guess.
            let measured = reads_per_run(&linked).is_some_and(|pages| pages >= MEASURED_READS);
            let confidence = if c.impact_pct >= 50.0 && measured && rows.is_some_and(|r| r >= SCAN_ROWS) {
                Confidence::High
            } else {
                Confidence::Medium
            };
            (culprit_check_kit::share_score(impact.share * gain), confidence)
        }
        None => (
            (6.0 * (c.weight + 1.0).log10()).clamp(4.0, 40.0),
            if lookups >= 1000.0 { Confidence::Medium } else { Confidence::Low },
        ),
    };
    // Azure SQL weighs the same index over a longer history than the optimizer's counters, which reset on restart.
    if azure.is_some() {
        confidence = Confidence::High;
    }
    let mut actionability = None;
    let (mut inactive, mut last_seen) = (false, None);
    if let Some(a) = asked.as_ref().filter(|a| a.stopped()) {
        // An old request is history even if an associated query hash still runs with another plan.
        actionability = Some(Actionability::History);
        inactive = all_stopped;
        severity = Severity::Low;
        score *= 0.25;
        last_seen = UtcInstant::parse(&a.last).ok();
    }
    let writes = || {
        measured_table_writes(
            Some(table),
            base.indexes_on(&c.schema, &c.table),
            base.fields().pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
            base.fields().taken_at.as_str(),
        )
        .filter(|(writes, _)| *writes > 0.0)
    };
    let shape = if small {
        actionability = Some(Actionability::Information);
        severity = Severity::Low;
        confidence = Confidence::Medium;
        score *= 0.25;
        Shape::TooSmall(TooSmall {
            rows: rows.unwrap_or_default(),
            stopped: all_stopped,
            writes: writes(),
            serving: inputs.catalog.serving(c.shape()),
            inactive,
        })
    } else if let Some(a) = asked.as_ref().filter(|_| !inactive) {
        actionability = Some(if a.stopped() { Actionability::History } else { Actionability::Information });
        severity = Severity::Low;
        score = culprit_check_kit::severity_score(Severity::Low);
        Shape::Previous
    } else if inactive {
        // A request no query in the window made is history: it gets no index of its own.
        Shape::Stopped { writes: writes() }
    } else {
        // Columns to include matter only for an index worth creating.
        Shape::Advice(trim(&mut c))
    };
    IndexRequest::Request(Request {
        c,
        linked,
        rows,
        asked,
        history,
        impact,
        azure,
        severity,
        score,
        confidence,
        actionability,
        inactive,
        last_seen,
        shape,
    })
}

fn decision<'s>(case: IndexRequest<'s>, observed: Option<&TableStat>) -> Decision<IndexCase<IndexRequest<'s>>> {
    let (candidate, linked, severity, confidence, score) = match &case {
        IndexRequest::Literal(literal) => {
            (&literal.c, &literal.linked, literal.severity, literal.confidence, literal.score)
        }
        IndexRequest::Request(request) => {
            (&request.c, &request.linked, request.severity, request.confidence, request.score)
        }
    };
    let table = format!("{}.{}", candidate.schema, candidate.table);
    let keys = candidate.keys();
    let mut out = IndexDecision::new(candidate.subject_key(), Subject { kind: SubjectKind::Table, name: table });
    out.severity = severity;
    out.confidence = confidence;
    out.evidence.impact.score = ScoreBasis::Explicit(score);
    out.facts.workload_dependency = Some(WorkloadDependency::CurrentStatements);
    if let Some(table) = observed {
        out.facts.catalog_refs = vec![table.into()];
    }
    out.facts.index_keys = keys;
    out.facts.focuses_plan_view = true;
    out.evidence.queries =
        linked.iter().map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None }).collect();
    if let IndexRequest::Request(request) = &case {
        out.actionability = request.actionability.unwrap_or_default();
        if let Some(impact) = request.impact.as_ref().filter(|_| !matches!(request.shape, Shape::Previous)) {
            out.metrics.push(IndexMetric::said(key!("common.metric.share_of_db_time"), impact.share, Unit::Ratio));
            out.evidence.impact.db_time_share = Some(impact.share);
            out.evidence.impact.time_ms_per_day = impact.per_day_ms;
        }
        out.facts.nothing_to_check = match request.shape {
            Shape::TooSmall(_) => Some(NothingToCheck::WhileSmall),
            Shape::Stopped { .. } => Some(NothingToCheck::UntilItReturns),
            _ => None,
        };
        out.evidence.inactive = request.inactive;
        out.evidence.last_seen = request.last_seen.clone();
    }
    out.metrics.extend([
        IndexMetric::said(key!("check.missing_index.metric.lookups"), candidate.lookups(), Unit::Count),
        IndexMetric::said(key!("check.missing_index.metric.improvement"), candidate.improvement(), Unit::Ratio),
    ]);
    if let IndexRequest::Request(request) = &case
        && let Some(rows) = request.rows
    {
        out.metrics.push(IndexMetric::said(key!("common.metric.rows_in_table"), rows, Unit::Rows));
    }
    out.finish(case)
}
struct LastAsked {
    /// The latest of the merged requests' last use.
    last: String,
    /// Seconds from then to the end of the scan's data.
    silence: f64,
}

impl LastAsked {
    /// History: the queries that wanted it stopped, said only once the silence covers a day
    /// ([`silent_long_enough`], the rule for statements too).
    fn stopped(&self) -> bool {
        silent_long_enough(self.silence)
    }

    /// The window it was asked for before, as words ("the last 2 hours"): the workload's, or, without query history,
    /// the last week.
    fn window(&self, workload: Option<&Workload>) -> String {
        match workload {
            Some(w) => w.window_phrase(),
            None => t!("check.missing_index.window.last_week"),
        }
    }

    /// [`LastAsked::window`] as a sentence names what belongs to it, before a noun ("the last 2 hours'").
    fn window_possessive(&self, workload: Option<&Workload>) -> String {
        match workload {
            Some(w) => w.window_possessive(),
            None => t!("check.missing_index.window_of.last_week"),
        }
    }
}

/// When SQL Server's optimizer last wanted the index, when that is before the scan's window (or, without query
/// history, before the last week: a weekly job has had its chance): none of the window's queries wanted it. `None`
/// when one of the merged requests was wanted within it, or when it isn't known when.
fn wanted_before_window(base: &SnapshotBase, requests: &[&MissingIndex], c: &Candidate) -> Option<LastAsked> {
    let taken_at = base.fields().taken_at.as_str();
    let (end, start) = match &base.fields().workload {
        Some(w) => {
            let end = format::epoch_seconds(w.window_end.as_deref().unwrap_or(taken_at))?;
            (end, end - w.measurement_hours().unwrap_or_default() * 3600.0)
        }
        None => {
            let end = format::epoch_seconds(taken_at)?;
            (end, end - DAYS_WITHOUT_WORKLOAD * 86_400.0)
        }
    };
    let mut latest: Option<(f64, &str)> = None;
    // Even a request below the candidate's count threshold proves that this same key was wanted more recently.
    for m in c.activity(requests) {
        let text = m.last_used.as_deref()?;
        let at = format::epoch_seconds(text)?;
        if latest.is_none_or(|(l, _)| at > l) {
            latest = Some((at, text));
        }
    }
    let (at, text) = latest?;
    (at < start).then(|| LastAsked { last: text.to_string(), silence: end - at })
}

fn reads_per_run(linked: &[&QueryStat]) -> Option<f64> {
    let runs: f64 = linked.iter().map(|q| q.executions).sum();
    let reads: f64 = linked.iter().map(|q| q.logical_reads).sum::<Option<f64>>()?;
    (runs > 0.0).then(|| reads / runs)
}

struct TooSmall<'a> {
    rows: f64,
    /// The requests, or the statements that made them, stopped: told in the past.
    stopped: bool,
    /// The table's writes, and the days they cover.
    writes: Option<(f64, f64)>,
    /// An index the table has that already narrows these lookups by most of their columns: what they can use
    /// meanwhile, and the columns it leads with.
    serving: Option<(&'a IndexStat, Vec<String>)>,
    /// The statements that wanted it stopped running.
    inactive: bool,
}

fn too_small_words(
    f: &mut culprit_check_kit::Words,
    c: &Candidate,
    linked: &[&QueryStat],
    small: &TooSmall<'_>,
    context: &RequestWords<'_>,
) {
    let table_name = format!("{}.{}", c.schema, c.table);
    f.title = t!(
        "check.missing_index.title.too_small",
        table = &c.table,
        tense = if small.stopped { "past" } else { "present" }
    );
    let time_ms: f64 = linked.iter().map(|q| q.total_time_ms).sum();
    let (took, window) = match (linked.len(), context.workload) {
        (0, _) | (_, None) => ("no", String::new()),
        (_, Some(w)) => ("yes", w.window_phrase()),
    };
    let mut summary = vec![t!(
        "check.missing_index.fix.too_small",
        table = &table_name,
        rows = format::count(small.rows),
        took = took,
        n = linked.len(),
        time = format::duration(time_ms),
        window = window,
        keys = format::list(&c.keys()),
        written = if small.writes.is_some() { "yes" } else { "no" },
        how_many = small.writes.map(|(writes, days)| context.writes(writes, days)).unwrap_or_default()
    )];
    if let Some((i, seeks)) = &small.serving {
        let (filtered, filter) = i.filter.as_deref().map_or_else(
            || ("no", String::new()),
            |filter| ("yes", culprit_check_kit::index_filter::readable_filter(filter)),
        );
        summary.push(t!(
            "check.missing_index.fix.too_small_serving",
            index = &i.name,
            seeks = format::list(seeks),
            filtered = filtered,
            filter = &filter
        ));
    }
    let rows = format::count(SCAN_ROWS);
    summary.push(if small.inactive {
        t!("check.missing_index.fix.too_small_reconsider", rows = &rows)
    } else {
        t!("check.missing_index.fix.too_small_create", rows = &rows)
    });
    f.fix = Some(Fix { summary: summary.join(" "), sql: None, cost: None });
    f.verify = vec![t!("check.missing_index.verify.too_small", table = &table_name, rows = &rows)];
    f.caveats.push(t!("check.missing_index.caveat.per_query"));
}

/// Under a day: none of the window's statements asked for it, too soon to say they stopped.
fn lately_sentence(workload: Option<&Workload>, a: &LastAsked) -> String {
    t!(
        "check.missing_index.lately",
        window = a.window_possessive(workload),
        when = format::when_phrase(&a.last),
        silence = format::duration(a.silence * 1000.0)
    )
}

struct RequestWords<'a> {
    workload: Option<&'a Workload>,
    taken_at: &'a str,
    window: CounterWindow,
}

impl RequestWords<'_> {
    fn writes(&self, total: f64, days: f64) -> String {
        self.window.how_many(total, days, key!("common.noun.write"))
    }
}
fn request_words(r: &Request<'_>, context: &RequestWords<'_>, native_fix: Option<IndexFix>) -> Words {
    let c = &r.c;
    let linked = &r.linked;
    let keys = c.keys();
    let table_name = format!("{}.{}", c.schema, c.table);
    let key_text = format::list(&keys);
    let lookups = c.lookups();
    let tense = if r.history { "past" } else { "present" };
    let mut f = Words {
        title: t!("check.missing_index.title", table = &c.table, keys = &key_text, tense = tense),
        ..Words::default()
    };
    let mut summary = vec![
        t!(
            "check.missing_index.summary.asked",
            table = &table_name,
            keys = &key_text,
            lookups = format::count(lookups),
            since = context.window.period.say()
        ),
        t!(
            "check.missing_index.summary.reads_more",
            tense = tense,
            table = &table_name,
            counted = if r.rows.is_some() { "yes" } else { "no" },
            rows = r.rows.map(format::count).unwrap_or_default()
        ),
        t!(
            "check.missing_index.summary.estimate",
            tense = tense,
            percent = format::digits(format!("{:.0}", c.impact_pct))
        ),
    ];
    match &r.impact {
        Some(impact) => {
            summary.push(t!(
                "check.missing_index.summary.share",
                n = linked.len(),
                tense = tense,
                share = format::percent(impact.share)
            ));
            f.impact_label = format::database_time_share(impact.share);
            f.impact_label_key = key!("support.impact.share").into();
        }
        None => {
            if linked.is_empty() && context.workload.is_some() {
                summary.push(match r.asked.as_ref().filter(|a| !a.stopped()) {
                    Some(a) => lately_sentence(context.workload, a),
                    None => t!("check.missing_index.summary.no_query"),
                });
            }
            f.impact_label = t!("check.missing_index.impact.lookups", lookups = format::count(lookups));
        }
    }
    if let Some(score) = r.azure {
        summary.push(t!(
            "check.missing_index.summary.azure",
            scored = if score.is_some() { "yes" } else { "no" },
            score = score.map(|s| format::digits(format!("{s:.0}"))).unwrap_or_default()
        ));
    }
    f.summary = summary.join(" ");
    match &r.asked {
        Some(a) if a.stopped() => f.caveats.push(t!(
            "check.missing_index.caveat.last_asked",
            date = format::friendly_date(&a.last, context.taken_at),
            silence = format::duration(a.silence * 1000.0)
        )),
        // Said in the summary when no query of the window is linked to it; beside linked ones, as a caveat.
        Some(a) if !linked.is_empty() => f.caveats.push(lately_sentence(context.workload, a)),
        _ => {}
    }
    match &r.shape {
        Shape::TooSmall(small) => too_small_words(&mut f, c, linked, small, context),
        Shape::Previous => {
            let a = r.asked.as_ref().expect("a request made before the window");
            f.title = t!("check.missing_index.title.previous", table = &c.table, keys = &key_text);
            f.summary = t!(
                "check.missing_index.summary.previous",
                when = format::when_phrase(&a.last),
                window = a.window(context.workload),
                lookups = format::count(lookups),
                since = context.window.period.say()
            );
            f.impact_label = t!("check.missing_index.impact.previous");
            f.impact_label_key.clear();
            f.query_notes = (0..linked.len()).map(|_| Some(t!("check.missing_index.query_note.previous"))).collect();
            f.fix = Some(Fix { summary: t!("check.missing_index.fix.previous"), sql: None, cost: None });
            f.verify = vec![t!("check.missing_index.verify.previous")];
        }
        Shape::Stopped { writes } => {
            f.fix = Some(Fix {
                summary: match writes {
                    Some((writes, days)) => t!(
                        "check.missing_index.fix.stopped_written",
                        keys = &key_text,
                        table = &table_name,
                        how_many = context.writes(*writes, *days)
                    ),
                    None => t!("check.missing_index.fix.stopped"),
                },
                sql: None,
                cost: None,
            });
            f.verify = vec![t!("check.missing_index.verify.stopped")];
        }
        Shape::Advice(Omissions { large, wide }) => {
            if let Some(large) = large {
                f.caveats.push(large.note(&c.schema, &c.table));
            }
            if let Some(more) = wide {
                f.caveats.push(t!("check.missing_index.caveat.wide_include", count = format::digits(more.to_string())));
            }
            let IndexFix { fix, widens, .. } = native_fix.expect("the qualified host supplies index advice");
            // A widen rebuilds an existing index under its own name: the queries seek that one, not a new one.
            f.verify = vec![match (&widens, fix.sql.is_some()) {
                (Some(name), true) => t!("check.missing_index.verify.rebuilt", index = name),
                (Some(name), false) => t!("check.missing_index.verify.existing", index = name),
                (None, _) => t!("check.missing_index.verify.candidate"),
            }];
            if !linked.is_empty() {
                f.verify.push(match &widens {
                    Some(name) => t!("check.missing_index.verify.queries_use", index = name),
                    None => t!("check.missing_index.verify.queries_use_new"),
                });
            }
            f.fix = Some(fix);
            f.caveats.push(t!("check.missing_index.caveat.per_query"));
        }
    }
    f
}
pub struct LiteralFilter<'s> {
    c: Candidate,
    linked: Vec<&'s QueryStat>,
    miss: FilteredIndex<'s>,
    /// The included columns left out because they hold large objects.
    large: Option<LargeIncludes>,
    remainder: Remainder,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn literal_filter<'s>(
    c: Candidate,
    linked: Vec<&'s QueryStat>,
    miss: FilteredIndex<'s>,
    large: Option<LargeIncludes>,
) -> LiteralFilter<'s> {
    let remainder = miss.remainder(&c.include);
    LiteralFilter {
        // Whether the rest is worth an index of its own is only known once the queries use the one there is.
        confidence: if matches!(remainder, Remainder::Index { .. }) { Confidence::Low } else { Confidence::Medium },
        score: (4.0 * (c.weight + 1.0).log10()).clamp(2.0, 20.0),
        severity: Severity::Low,
        c,
        linked,
        miss,
        large,
        remainder,
    }
}

fn literal_words(
    l: &LiteralFilter<'_>,
    context: &RequestWords<'_>,
    sql: Option<culprit_model::SuggestedSql>,
    cost: Option<String>,
) -> Words {
    let (c, linked, miss) = (&l.c, &l.linked, &l.miss);
    let mut f = Words::default();
    let index = miss.index;
    let columns = format::list(&miss.columns());
    let literals = miss.literals();
    let lookups = c.lookups();
    let n = linked.len();
    let index_keys: Vec<_> = index.key_names().into_iter().map(str::to_owned).collect();
    let equality = miss.equality();
    let partial = !matches!(l.remainder, Remainder::Nothing);
    if let Some(large) = &l.large {
        f.caveats.push(large.note(&c.schema, &c.table));
    }

    f.title = t!("check.missing_index.title.literal", n = n, table = &c.table, columns = &columns, index = &index.name);
    let table = format!("{}.{}", c.schema, c.table);
    let asked = if miss.missing_range.is_empty() {
        t!(
            "check.missing_index.summary.literal_serves",
            table = &table,
            keys = format::list(&c.keys()),
            lookups = format::count(lookups),
            since = context.window.period.say(),
            index = &index.name,
            index_keys = format::list(&index_keys),
            literals = &literals
        )
    } else {
        t!(
            "check.missing_index.summary.literal_finds",
            table = &table,
            keys = format::list(&c.keys()),
            lookups = format::count(lookups),
            since = context.window.period.say(),
            index = &index.name,
            index_keys = format::list(&index_keys),
            literals = &literals,
            equality = format::list(equality),
            range = format::list(&miss.missing_range)
        )
    };
    f.summary = [asked, t!("check.missing_index.summary.literal_filtered", n = n, columns = &columns)].join(" ");
    f.impact_label = t!("check.missing_index.impact.lookups", lookups = format::count(lookups));
    let (summary, sql) = match (&l.remainder, sql) {
        (Remainder::Index { include, .. }, Some(sql)) => {
            let replaces = index_keys.len() == equality.len()
                && !index.is_unique
                && !index.is_primary_key
                && index.include.iter().all(|i| include.iter().any(|c| c.eq_ignore_ascii_case(i)));
            let mut summary = vec![t!(
                "check.missing_index.fix.literal_index",
                literals = &literals,
                n = n,
                index = &index.name,
                equality = format::list(equality),
                range = format::list(&miss.missing_range),
                columns = &columns
            )];
            if replaces {
                summary.push(t!("check.missing_index.fix.literal_replaces", index = &index.name));
            }
            (summary.join(" "), Some(sql))
        }
        (Remainder::Include(missing), Some(sql)) => (
            t!(
                "check.missing_index.fix.literal_include",
                literals = &literals,
                n = n,
                index = &index.name,
                missing = format::list(missing),
                missing_n = missing.len()
            ),
            Some(sql),
        ),
        _ => (t!("check.missing_index.fix.literal_nothing", literals = &literals, n = n, index = &index.name), None),
    };
    // The write cost of "this index" only beside the SQL that creates it.
    f.fix = Some(Fix { summary, sql, cost });
    f.verify = vec![if partial {
        t!("check.missing_index.verify.literal_partial", index = &index.name)
    } else {
        t!("check.missing_index.verify.literal", index = &index.name)
    }];
    f.caveats.push(t!("check.missing_index.caveat.literal_values", n = n, columns = &columns, index = &index.name));
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filtered_index_lacks_only_the_columns_it_neither_filters_on_nor_holds() {
        let names = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect::<Vec<_>>();
        let conditions = [("is_deleted".to_owned(), "0".to_owned())];
        let lacking = |include: &[&str]| {
            let keys = names(&["is_deleted", "customer_id"]);
            remaining_columns(&conditions, &keys, &[], &["customer_id"], &names(&["total"]), &names(include))
        };
        assert!(matches!(lacking(&["is_deleted", "customer_id", "total"]), Remainder::Nothing));
        let missing = lacking(&["is_deleted", "total", "note"]);
        assert!(matches!(missing, Remainder::Include(columns) if columns == ["note"]));
    }
}
