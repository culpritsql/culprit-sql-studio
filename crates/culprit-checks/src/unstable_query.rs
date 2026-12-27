//! Diagnose variable recorded executions without assigning their aggregate waits to the tail.

use std::sync::LazyLock;

use crate::refine::WriteSuccessorIndex;
use crate::table_catalog::TableCatalogIndex;
use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, SharedCheck, Tense, Verdict, Wording, Words,
    evidence::{
        complete_workload, query_stopped,
        requirements::{QueryMeasure, Requirement},
        severity_for_workload_time,
    },
    lock_advice::{CaptureWords, LockHolder},
    query_health::totals_basis,
    recorded_waits::IntervalHistoryPolicy,
    workload_finding::{number, query_impact, rate_per_day_of},
};
use culprit_model::{
    EngineId, EngineRefusal, Fix, Profile, Result, Severity, Unit, WorkloadKind,
    catalog::{ForeignKey, Setting},
    finding::{Category, Confidence, FindingRole, QueryRef, Subject, SubjectKind},
    format, key, t,
    workload::{QueryStat, ScanSpan, Workload},
};
use std::cell::OnceCell;
use std::collections::BTreeMap;

mod recorded;
mod writes;
use recorded::Recorded;

/// Only an independently admitted plan with the same owner at the same
/// workload position can supply write evidence.
type PlanOwners = BTreeMap<usize, EngineId>;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(
        SharedCheck::UnstableQuery,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::Variance)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.unstable_query.info.title"),
            description: culprit_model::t!("check.unstable_query.info.description"),
        },
    );
    decl.refine_role = Some(FindingRole::UnstableQuery);
    decl.work = Some(culprit_model::workload::share::WorkMeasure::Elapsed);
    decl
});

pub struct UnstableDiagnosis {
    plan_owners: Contributed<PlanOwners>,
    capture_waits: CaptureWords,
    local_waits: Option<fn() -> String>,
    history: IntervalHistoryPolicy,
}

impl UnstableDiagnosis {
    pub fn bind(
        plan_owners: Contributed<PlanOwners>,
        capture_waits: CaptureWords,
        local_waits: Option<fn() -> String>,
        history: IntervalHistoryPolicy,
    ) -> Self {
        Self { plan_owners, capture_waits, local_waits, history }
    }
}

impl Diagnosis for UnstableDiagnosis {
    type Case<'s> = UnstableQuery<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(cases(scan, scan.statement_contributions(&self.plan_owners)?, self.history)?
            .into_iter()
            .map(decision)
            .collect())
    }
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: case.severity,
            confidence: Confidence::Medium,
            actionability: Default::default(),
        }
    }
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self)
    }
}

culprit_check_kit::diagnose!(UnstableDiagnosis);

fn decision(case: UnstableQuery<'_>) -> Decision<UnstableQuery<'_>> {
    let subject_key = case.query.id.clone();
    let subject = Subject { kind: SubjectKind::Query, name: subject_key.clone() };
    let evidence = Evidence {
        impact: ImpactEvidence {
            score: ScoreBasis::DatabaseTimeShare(case.slow_share),
            db_time_share: Some(case.slow_share),
            time_ms_per_day: case.time_ms_per_day,
        },
        queries: vec![QueryRef { id: subject_key.clone(), plan_node: None, note: None }],
        metrics: metrics(&case),
        ..Default::default()
    };
    let tense = if case.stopped { Tense::Historical } else { Tense::Current };
    Decision { case, subject_key, subject, evidence, tense, facts: Default::default(), rate_basis: Default::default() }
}

fn metrics(case: &UnstableQuery<'_>) -> Vec<MetricEvidence> {
    let unkeyed = |value| MetricEvidence { key: None, value: MetricValue::Number { value, unit: Unit::Ms } };
    let mut metrics = Vec::new();
    let measured_average = case.workload.statement_mean_ms(case.query);
    if let Some(scans) = case.scans {
        metrics.push(number(key!("check.unstable_query.metric.average_scans"), measured_average, Unit::Ms));
        if scans.mean_differs(case.query) {
            metrics.push(unkeyed(case.query.mean_time_ms));
        }
    } else {
        metrics.push(number(key!("check.unstable_query.metric.average"), measured_average, Unit::Ms));
    }
    metrics.extend([
        number(key!("check.unstable_query.metric.slowest"), case.max, Unit::Ms),
        number(key!("check.unstable_query.metric.stddev"), case.stddev, Unit::Ms),
        unkeyed(case.excess),
    ]);
    if let Some(io) = case.waited.as_ref().and_then(|wait| wait.io_ms) {
        metrics.push(number(key!("check.unstable_query.metric.io"), io, Unit::Ms));
    }
    metrics
}

fn metric_labels(case: &UnstableQuery<'_>) -> Vec<String> {
    let mut labels = Vec::new();
    if let Some(scans) = case.scans {
        labels.push(t!("check.unstable_query.metric.average_scans"));
        if scans.mean_differs(case.query) {
            labels.push(t!("check.unstable_query.metric.average_over", window = case.workload.window_phrase()));
        }
    } else {
        labels.push(t!("check.unstable_query.metric.average"));
    }
    labels.extend([t!("check.unstable_query.metric.slowest"), t!("check.unstable_query.metric.stddev")]);
    labels.push(match totals_basis(case.workload, case.query) {
        Some(basis) => t!("check.unstable_query.metric.extra_over", basis = basis),
        None => t!("check.unstable_query.metric.extra"),
    });
    if case.waited.as_ref().and_then(|wait| wait.io_ms).is_some() {
        labels.push(t!("check.unstable_query.metric.io"));
    }
    labels
}

/// How far a statement's run times spread: the standard deviation over the average, and the slowest run over it.
const UNSTABLE_CV: f64 = 3.0;
const UNSTABLE_MAX_FACTOR: f64 = 50.0;

/// The slow runs behind a wide spread, when it takes more than one slow run to explain it. One outlier among many fast
/// runs (a lock wait during a migration, a cold cache after a restart) inflates the standard deviation on its own: the
/// spread has to stay wide without the slowest run's share of it. Returns the least time the slow runs spent beyond
/// the average (ms): every slow run is at most the slowest one, so the variance they explain needs at least that much.
/// How many runs there were needs no limit: a slowest run of fifty averages takes at least fifty runs.
fn unstable_excess_ms(q: &QueryStat) -> Option<f64> {
    let (sd, max, n, mean) = (q.stddev_time_ms?, q.max_time_ms?, q.executions, q.mean_time_ms);
    if sd / mean < UNSTABLE_CV || max < mean * UNSTABLE_MAX_FACTOR || max < 1000.0 {
        return None;
    }
    let variance = sd * sd;
    let rest_variance = variance - (max - mean).powi(2) / n;
    let rest_mean = (mean * n - max) / (n - 1.0);
    // A saved row can contradict itself: a slowest run that took all the time its average allows.
    if rest_mean <= 0.0 || rest_variance.sqrt() / rest_mean < UNSTABLE_CV {
        return None;
    }
    // Σ(x − mean)² over the slow runs ≤ (max − mean)·Σ(x − mean); the fast runs add at most mean² each.
    let excess = ((variance - mean * mean) * n / (max - mean)).min(q.total_time_ms);
    // Each slow run is at most the slowest, so it took at least excess / (max − mean) of them: two runs that hit one
    // blocking incident aren't a statement whose runs swing, however wide they make the spread.
    (excess / (max - mean) >= crate::runtime_variation::MIN_TAIL_RUNS).then_some(excess)
}

/// A statement whose run times swing on one plan, and what its numbers establish about why.
pub struct UnstableQuery<'s> {
    workload: &'s Workload,
    settings: &'s [Setting],
    query: &'s QueryStat,
    stddev: f64,
    max: f64,
    /// The slow runs' time beyond the average (ms), at least.
    excess: f64,
    /// That as a share of the workload, and a day where the window says so.
    slow_share: f64,
    time_ms_per_day: Option<f64>,
    severity: Severity,
    /// It stopped running: told in the past.
    stopped: bool,
    /// What Culprit's scans measured of it, where they did.
    scans: Option<ScanSpan>,
    /// A statement that writes the values it is given: what its runs can have waited for.
    waited: Option<WriteWaits<'s>>,
    /// What the engine recorded of its waits.
    recorded: Recorded,
}

fn cases<'s>(
    scan: &Scan<'s>,
    plan_owners: &PlanOwners,
    history: IntervalHistoryPolicy,
) -> Result<Vec<UnstableQuery<'s>>> {
    let fields = scan.base().fields();
    let Some(workload) = fields.workload.as_ref() else {
        return Ok(Vec::new());
    };
    let complete = complete_workload(workload, &fields.sources);
    if plan_owners
        .iter()
        .any(|(&position, owner)| workload.queries[position].plan.as_ref().is_none_or(|plan| &plan.engine != owner))
    {
        return Err(EngineRefusal::InvalidSource.into());
    }
    let inputs = || {
        scan.application_queries().map(|(position, query)| {
            let plan = query.plan.as_ref().filter(|_| plan_owners.contains_key(&position));
            (position, query, plan)
        })
    };
    let profile = scan.engine().spec();
    let catalog = OnceCell::new();
    let active = OnceCell::new();
    Ok(inputs()
        .filter_map(|(_, q, plan)| {
            if q.workload_plans().len() > 1 {
                return None;
            }
            let (stddev, max) = (q.stddev_time_ms?, q.max_time_ms?);
            let excess = unstable_excess_ms(q)?;
            let impact = query_impact(workload, &[q])?;
            let slow_share = workload.share_of(excess, q);
            if impact.share < 0.01 || slow_share < 0.005 {
                return None;
            }
            let scans = workload.scans_of(q);
            // A visible values-only write narrows the diagnostic possibilities. Waits, triggers and constraints
            // can do work absent from this plan, so it does not prove that every slow run was waiting.
            let stopped = query_stopped(workload, q, complete).is_some();
            let waited =
                plan.filter(|plan| profile.abilities().sessions && writes::writes_without_reading(plan)).map(|plan| {
                    let grammar = profile.grammar();
                    let catalog = catalog.get_or_init(|| TableCatalogIndex::build(&fields.tables, grammar));
                    let target = catalog.write_target(q, Some(plan), &fields.server.database, grammar).ok().flatten();
                    let successor = target.filter(|_| stopped).and_then(|target| {
                        active
                            .get_or_init(|| {
                                WriteSuccessorIndex::build(
                                    catalog,
                                    &fields.server.database,
                                    grammar,
                                    workload,
                                    complete,
                                    inputs(),
                                )
                            })
                            .find_for(target, q, workload)
                    });
                    WriteWaits::read(scan.base(), grammar, target, q, stopped, excess, successor)
                });
            Some(UnstableQuery {
                query: q,
                workload,
                settings: &fields.settings,
                stddev,
                max,
                excess,
                slow_share,
                // What the slow runs cost, not the whole statement's time: the share and the time a day shown beside
                // the finding (its row, the dashboard, the digest, an agent's view) are what its label says, and so are
                // the grade and the rank. The statement's own share is on the statement (a brief's "Queries
                // involved").
                time_ms_per_day: workload.per_day_measured(excess).filter(|_| workload.runs_per_day_of(q).is_some()),
                // Totals can hold slow runs of long ago. Only Culprit's scans say what the statement costs now.
                severity: if workload.is_cumulative() && scans.is_none() {
                    Severity::Low
                } else {
                    severity_for_workload_time(
                        Some(workload),
                        rate_per_day_of(workload, &[q], excess),
                        excess,
                        slow_share,
                    )
                },
                stopped,
                scans,
                waited,
                // Aggregate waits retain observed candidates without assigning them to particular slow calls.
                recorded: Recorded::read(history.wait_source(workload.kind()), q),
            })
        })
        .collect())
}

fn words(wording: &Wording<'_>, case: &UnstableQuery<'_>, guidance: &UnstableDiagnosis) -> Words {
    let q = case.query;
    let profile = wording.profile();
    let workload = case.workload;
    let mut f = Words {
        impact_label: if workload.kind() == Some(WorkloadKind::SlowLog) {
            t!("check.unstable_query.impact.logged", share = format::percent(case.slow_share))
        } else {
            t!("check.unstable_query.impact", share = format::percent(case.slow_share))
        },
        ..Default::default()
    };
    // A statement that stopped running is told in the past. Its average as every surface states it (over Culprit's
    // scans where they measured it); the spread below is the source's own, over its totals.
    let tense = if case.stopped { "past" } else { "present" };
    f.title = t!(
        "check.unstable_query.title",
        query = wording.query_handle_of(q).leading_words(),
        tense = tense,
        mean = format::duration(workload.statement_mean_ms(q)),
        max = format::duration(case.max)
    );
    // One retained plan backs "same plan"; elsewhere the engine keeps no plan identity per run.
    let same = if q.workload_plans().len() == 1 { "plan" } else { "statement" };
    let excess = format::duration(case.excess);
    // The spread is the source's, over its totals: where the title's average (Culprit's scans') is twice or half
    // theirs, the one the slow runs are measured against is named; the excess is the totals' otherwise.
    let spread = match (case.scans.filter(|s| s.mean_differs(q)), totals_basis(workload, q)) {
        (Some(s), _) => t!(
            "check.unstable_query.summary.spread_scans",
            same = same,
            excess = excess,
            mean = format::duration(q.mean_time_ms),
            window = workload.window_phrase(),
            scans_mean = format::duration(s.mean_ms().unwrap_or(q.mean_time_ms)),
            scans = s.phrase()
        ),
        (None, Some(basis)) => {
            t!("check.unstable_query.summary.spread_basis", same = same, excess = excess, basis = basis)
        }
        (None, None) => t!("check.unstable_query.summary.spread", same = same, excess = excess),
    };
    let why = if let Some(w) = &case.waited {
        w.summary(profile)
    } else if let Some(local_waits) = guidance.local_waits.filter(|_| !profile.abilities().sessions) {
        local_waits()
    } else {
        case.recorded.sentence(profile.server_name(wording.server()), case.excess)
    };
    f.summary = [spread, why].join(" ");
    f.metric_labels = metric_labels(case);
    // Parameter comparisons remain an investigation; aggregate waits do not select a cause.
    let mut fix = match &case.waited {
        Some(waited) => waited.fix(wording, workload, case.settings, guidance),
        None => crate::runtime_variation::runtime_variation_fix(),
    };
    if case.waited.is_none() && case.recorded.has_positive_locks() {
        // Aggregate lock totals do not identify the slow calls. Preserve both investigations rather than forcing
        // the lock-only or parameter-only ladder, and do not generate a guessed owner's command.
        fix.summary =
            [t!("check.unstable_query.fix.watch"), t!("check.unstable_query.fix.inspect"), fix.summary].join(" ");
    }
    f.fix = Some(fix);
    f.verify = vec![verify_new_runs(workload, profile, guidance.history)];
    if profile.explain_aggregate_run_variation() {
        // A plan that reads no table has no values to blame: which ones were slow doesn't matter.
        let unknown = if case.waited.is_some() { "calls" } else { "values" };
        let engine = profile.label();
        f.caveats.push(match q.first_seen.as_deref() {
            Some(at) => t!(
                "check.unstable_query.caveat.since",
                engine = engine,
                since = format::short_when(at),
                unknown = unknown
            ),
            None => t!(
                "check.unstable_query.caveat.window",
                engine = engine,
                window = workload.window_phrase(),
                unknown = unknown
            ),
        });
    }
    f
}

/// A spread must be checked on new runs: cumulative extrema and variance cannot isolate the runs after a fix.
pub fn verify_new_runs(workload: &Workload, profile: &Profile, history: IntervalHistoryPolicy) -> String {
    let compare = t!("check.unstable_query.verify.compare");
    if history.is_interval_history(workload.kind())
        && let Some(key) = history.unstable_verify_key
    {
        return [culprit_model::i18n::t(key, &[]), compare].join(" ");
    }
    match workload.kind() {
        Some(WorkloadKind::PlanCache) => [
            t!("check.unstable_query.verify.plan_cache"),
            compare,
            t!("check.unstable_query.verify.plan_cache_totals", source = workload.source_name()),
        ]
        .join(" "),
        Some(WorkloadKind::SlowLog | WorkloadKind::QueryLog) => {
            [t!("check.unstable_query.verify.log"), compare].join(" ")
        }
        _ => {
            let log = culprit_model::i18n::t(profile.unstable_query_guidance().verify_log_key, &[]);
            [
                t!("check.unstable_query.verify.capture", log = log),
                compare,
                t!("check.unstable_query.verify.totals", source = workload.source_name()),
            ]
            .join(" ")
        }
    }
}

/// What the runs of a statement that writes the values it is given can have waited for, from the catalog and the
/// statement's own counters: the rows its foreign keys check, its data-file time, and, once it stopped, what writes
/// the same table now.
struct WriteWaits<'a> {
    /// Its foreign keys, when it inserts: each new row is checked against the referenced row, which is read and
    /// share-locked.
    keys: Vec<&'a ForeignKey>,
    /// The unique index whose columns its column list names (the primary key first): every run looks its key up there
    /// before it writes, a read its plan doesn't show.
    key_index: Option<&'a str>,
    /// Whether another transaction can insert the key it inserts: the table has a unique index whose columns its
    /// column list names (a key the database generates, an identity or a sequence, never repeats). Unknown is true.
    same_key: bool,
    /// The share of its runs that inserted nothing: an insert of one row that skips a key already there (`ON CONFLICT
    /// DO NOTHING`, `INSERT IGNORE`), counted from the rows it inserted.
    inserted_nothing: Option<f64>,
    /// Its data-file reads and writes, when the engine timed them and they are a small part of the slow runs' time.
    io_ms: Option<f64>,
    /// The slow runs' extra time (ms), at least.
    excess: f64,
    /// The fewest slow runs that add up to it: each is at most the slowest run.
    fewest_slow: Option<f64>,
    /// The average run (ms), to tell a slow run from the others.
    mean_ms: f64,
    /// It stopped running (see `query_stopped`).
    stopped: bool,
    /// Once it stopped: a statement still running that writes the same table the same way, what may have replaced it.
    successor: Option<&'a QueryStat>,
}

/// A small recorded I/O total is context, not proof that every historical run was timed.
const SMALL_RECORDED_IO: f64 = 0.1;

impl<'a> WriteWaits<'a> {
    /// The tables its foreign keys check, as a sentence names them: "apps", "apps and users".
    fn parents(&self) -> String {
        let mut names: Vec<String> = Vec::new();
        for k in &self.keys {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(&k.ref_table)) {
                names.push(k.ref_table.clone());
            }
        }
        format::list(&names)
    }

    /// Why its runs swing and what they may have waited for: a guess the engine's numbers narrow, said as one.
    fn summary(&self, profile: &Profile) -> String {
        // What each run reads that its plan doesn't show: its key in the unique index, and the rows its foreign keys
        // check.
        let checks = (!self.keys.is_empty()).then(|| {
            let columns: Vec<String> = self.keys.iter().map(|k| k.columns.join(", ")).collect();
            let (columns, parents) = (format::list(&columns), self.parents());
            match (
                self.keys.len() == 1,
                profile.unstable_query_guidance().referenced_lock == culprit_model::ReferencedKeyLockKind::KeyShare,
            ) {
                (true, true) => t!("check.unstable_query.checks.one_key_share", columns = columns, parents = parents),
                (true, false) => t!("check.unstable_query.checks.one", columns = columns, parents = parents),
                (false, true) => t!("check.unstable_query.checks.many_key_share", columns = columns, parents = parents),
                (false, false) => t!("check.unstable_query.checks.many", columns = columns, parents = parents),
            }
        });
        let mut said = vec![match (self.key_index, checks) {
            (None, None) => t!("check.unstable_query.reads.none"),
            (None, Some(checks)) => t!("check.unstable_query.reads.checks", checks = checks),
            (Some(index), None) => t!("check.unstable_query.reads.key", index = index),
            (Some(index), Some(checks)) => t!("check.unstable_query.reads.key_checks", index = index, checks = checks),
        }];
        if let Some(nothing) = self.inserted_nothing {
            said.push(t!("check.unstable_query.inserted_nothing", share = format::percent(nothing)));
        }
        if let Some(io) = self.io_ms {
            said.push(t!(
                "check.unstable_query.recorded_io",
                io = format::duration(io),
                excess = format::duration(self.excess)
            ));
        }
        let mut waits: Vec<String> = Vec::new();
        if !self.keys.is_empty() {
            waits.push(t!("check.unstable_query.wait.transaction", referenced = self.referenced(profile)));
        }
        if self.same_key {
            waits.push(t!("check.unstable_query.wait.same_key"));
        }
        waits.push(t!("check.unstable_query.wait.table_lock"));
        waits.push(self.storage(profile));
        let last = waits.pop().unwrap_or_default();
        said.push(t!("check.unstable_query.waiting", waits = waits.join(", "), last = last));
        said.join(" ")
    }

    /// The storage a run can wait on, as this engine times a statement. PostgreSQL's statement time is the executor's:
    /// an autocommit statement's commit, and the WAL flush it waits for, come after it. SQL Server's Query Store and
    /// MySQL's statement events time an autocommit statement's commit with it.
    fn storage(&self, profile: &Profile) -> String {
        culprit_model::i18n::t(profile.unstable_query_guidance().storage_wait_key, &[])
    }

    /// What holds the referenced row a foreign key checks, the same words in the summary and the fix: PostgreSQL's
    /// FOR KEY SHARE waits only for a row lock, a delete or a change of the key; the others' shared lock waits for any
    /// change of the row.
    fn referenced(&self, profile: &Profile) -> String {
        use culprit_model::ReferencedKeyLockKind;
        match profile.unstable_query_guidance().referenced_lock {
            ReferencedKeyLockKind::InspectQuery { wording } => culprit_model::i18n::t(wording, &[]),
            ReferencedKeyLockKind::KeyShare => {
                t!("check.unstable_query.referenced.key_share", parents = self.parents())
            }
            ReferencedKeyLockKind::Shared => {
                t!("check.unstable_query.referenced.shared", parents = self.parents())
            }
        }
    }

    /// Where the slow runs are too few to catch while they happen: the fewest that add up to the extra time come less
    /// than once an hour over the data's window. Their count, and the window as a sentence names it.
    fn too_rare_to_watch(&self, w: &Workload) -> Option<(f64, String)> {
        let fewest = self.fewest_slow?.ceil();
        w.measurement_hours()
            .filter(|hours| !w.window_unknown() && *hours > 0.0 && fewest / hours < 1.0)
            .map(|_| (fewest, w.window_phrase()))
    }

    /// How to see the slow runs Live is unlikely to catch: the engine's log of slow statements and lock waits, set the
    /// way settings are set on this server (with its SQL, where it runs), or the retained interval-history waits
    /// already captured by the engine.
    fn record_slow_runs(
        &self,
        wording: &Wording<'_>,
        workload: &Workload,
        settings: &[Setting],
        capture: CaptureWords,
        history: IntervalHistoryPolicy,
    ) -> Option<(String, Option<culprit_model::AdviceSql>)> {
        // A run well past the average, and no lower than a tenth of a second: what the log keeps.
        let bar = [100.0, 200.0, 500.0, 1_000.0, 2_000.0, 5_000.0, 10_000.0]
            .into_iter()
            .find(|b| *b >= self.mean_ms * 20.0)
            .unwrap_or(10_000.0);
        if (history.is_interval_history(workload.kind()) || history.prefers_interval_waits_fix)
            && let Some(key) = history.unstable_waits_fix_key
        {
            return Some((culprit_model::i18n::t(key, &[]), None));
        }
        let profile = wording.profile();
        let guidance = profile.unstable_query_guidance();
        if guidance.can_log_slow_waits {
            let LockHolder { lead, sql } = capture(wording.server(), settings, Some(bar), profile);
            Some((lead, sql))
        } else {
            None
        }
    }

    /// What to do: watch the waits while it runs, have the next slow runs logged where they are too rare to watch,
    /// or, once it stopped, what took its place.
    fn fix(
        &self,
        wording: &Wording<'_>,
        workload: &Workload,
        settings: &[Setting],
        diagnosis: &UnstableDiagnosis,
    ) -> Fix {
        let profile = wording.profile();
        if self.stopped {
            let mut summary = vec![t!("check.unstable_query.fix.stopped")];
            if let Some(q) = self.successor {
                summary.push(t!(
                    "check.unstable_query.fix.successor",
                    query = &q.id,
                    handle = wording.query_handle_of(q).words()
                ));
                if let Some(ms) = q.max_time_ms {
                    summary.push(t!("check.unstable_query.fix.successor_slowest", slowest = format::duration(ms)));
                }
            }
            summary.push(t!("check.unstable_query.fix.historical"));
            return Fix { summary: summary.join(" "), sql: None, cost: None };
        }
        let rare = self.too_rare_to_watch(workload).and_then(|(fewest, window)| {
            Some((
                fewest,
                window,
                self.record_slow_runs(wording, workload, settings, diagnosis.capture_waits, diagnosis.history)?,
            ))
        });
        let mut sql = None;
        let mut summary = match rare {
            Some((fewest, window, (record, record_sql))) => {
                sql = record_sql;
                vec![t!("check.unstable_query.fix.too_rare", count = format::count(fewest), window = window), record]
            }
            None => vec![t!("check.unstable_query.fix.watch")],
        };
        let referenced = self.referenced(profile);
        summary.push(match (self.same_key, self.keys.is_empty()) {
            (true, true) => t!("check.unstable_query.fix.blockers.same_key"),
            (true, false) => t!("check.unstable_query.fix.blockers.same_key_referenced", referenced = referenced),
            (false, false) => t!("check.unstable_query.fix.blockers.referenced", referenced = referenced),
            (false, true) => t!("check.unstable_query.fix.blockers.table_lock"),
        });
        if self.io_ms.is_none() {
            use culprit_model::StorageWaitComparison;
            match profile.unstable_query_guidance().storage_comparison {
                StorageWaitComparison::None => {}
                StorageWaitComparison::Checkpoint => summary.push(t!("check.unstable_query.fix.compare_storage")),
                StorageWaitComparison::LogAndStorage => {
                    summary.push(t!("check.unstable_query.fix.compare_log_storage"))
                }
            }
        }
        summary.push(t!("check.unstable_query.fix.inspect"));
        Fix { summary: summary.join(" "), sql: sql.map(culprit_model::SuggestedSql::advice), cost: None }
    }
}

#[cfg(test)]
mod tests;
