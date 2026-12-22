//! Automatic tuning, forced plans and Azure index advice from one admitted SQL Server scan.
use crate::optimizer_requests::observations::{OptimizerInputs, RecordedAdvice};
use crate::workload_advice::{QueryStorePolicy, handle, native::ScopeManagement};
use culprit_check_kit::statement_handle::TableTarget;
use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, counter_period::CounterPeriod,
    evidence::requirements::Requirement,
};
use culprit_model::catalog::IndexStat;
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingCause, FindingPlanRecommendation, FindingRole, FixActionKind, QueryRef,
    SubjectKind,
};
use culprit_model::plan::{NodeKind, PlanNode, PortablePlan};
use culprit_model::workload::{QueryMatch, QueryPositions, QueryStat, Workload};
use culprit_model::{AdviceDisclosure, AdviceIdentifierQuote, AdviceSql, SensitiveKind, SuggestedSql};
use culprit_model::{
    Fix, MetricKey, ResolvedServer, Result, Severity, SnapshotBaseFields, Unit, WorkloadKind, format, key, t,
};
use culprit_mssql_portable::{PROFILE, advice_fragments as sql};

use super::{
    AutomaticTuningOption, ForcedPlan, PlanCommand, QueryHint, QueryStoreScope, RecommendedIndex, TuningAdvice,
    TuningRecommendation, base_score, decision, declaration, metric, text_metric, verdict,
};

mod digest;
mod forced_plans;
mod index_advice;
pub mod report;

use forced_plans::{FailureHint, Forced, ForcedPlans, ForcedScan, Forcing};
use index_advice::{CreateIndex, DropIndex};

pub const ID: &str = "tuning-advice";
pub const SOURCE: &str = "tuning";

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    declaration(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        FindingRole::TuningAdvice,
        &[Requirement::Source(SOURCE)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.tuning_advice.info.title"),
            description: culprit_model::t!("check.tuning_advice.info.description"),
        },
    )
});

struct QueryImpact {
    share: f64,
    per_day_ms: Option<f64>,
    severity: Severity,
}

/// A statement and only the plan admitted for it on the same scan.
struct TableRead<'a> {
    query: &'a QueryStat,
    plan: Option<&'a PortablePlan>,
}

pub struct TuningCheck<'a>(Arc<OptimizerInputs<'a>>);

impl<'a> TuningCheck<'a> {
    pub fn bind(inputs: Arc<OptimizerInputs<'a>>) -> Self {
        Self(inputs)
    }
}

struct ScanInput<'a, 'm> {
    fields: &'a SnapshotBaseFields,
    server: ResolvedServer<'a>,
    optimizer: &'m OptimizerInputs<'a>,
    recorded: &'m RecordedAdvice<'a>,
    tuning: &'a TuningAdvice,
    workload: Option<&'a Workload>,
    correcting: Option<bool>,
    read_write: bool,
    manage: Option<&'a QueryStoreScope>,
}

impl<'a> ScanInput<'a, '_> {
    fn can_change_index(&self, schema: &str, table: &str) -> bool {
        self.recorded.permits(self.optimizer.catalog.base(), schema, table)
    }

    fn application_reads(&self, schema: &str, table: &str) -> Vec<TableRead<'a>> {
        let target = TableTarget::from_catalog(
            &self.fields.server.database,
            schema,
            table,
            self.fields.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
        );
        let engine = self.server.engine();
        self.optimizer
            .catalog
            .base()
            .queries()
            .iter()
            .enumerate()
            .filter_map(|(position, query)| {
                let plan = self.optimizer.plan(position);
                if plan.is_some_and(|plan| plan.engine != engine.id()) || engine.spec().is_monitoring_text(&query.text)
                {
                    return None;
                }
                target.access(&query.text, plan, engine.grammar())?;
                Some(TableRead { query, plan })
            })
            .collect()
    }

    fn impact(&self, query: &QueryStat) -> Option<QueryImpact> {
        use culprit_check_kit::workload_finding::{query_impact, severity_for_impact};
        let impact = query_impact(self.workload?, &[query])?;
        Some(QueryImpact {
            share: impact.share,
            per_day_ms: impact.per_day_ms,
            severity: severity_for_impact(self.workload, &[query], &impact),
        })
    }
}

impl<'a> Diagnosis for TuningCheck<'a> {
    type Case<'s> = TuningCase<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let recorded = self.0.recorded(scan)?;
        let Some(tuning) = recorded.tuning else { return Ok(Vec::new()) };
        let fields = self.0.catalog.base().fields();
        let workload = fields.workload.as_ref().filter(|work| {
            work.kind() == Some(WorkloadKind::IntervalHistory)
                && work
                    .population_catalog
                    .as_ref()
                    .is_some_and(|catalog| tuning.plan_scope.qualifies(catalog, work.population.as_ref()))
        });
        let read_write = super::native::read_write(fields);
        let manage = tuning.plan_scope.can_manage(fields, workload).then_some(&tuning.plan_scope);
        let input = ScanInput {
            fields,
            server: ResolvedServer::open(&fields.server, scan.engine())?,
            optimizer: &self.0,
            recorded,
            tuning,
            workload,
            read_write,
            manage,
            correcting: scan.automatic_plan_correction(),
        };
        let mut keys = BTreeSet::new();
        Ok(tuning_cases(&input)
            .into_iter()
            .map(tuning_evidence)
            .filter(|d| keys.insert(d.subject_key.clone()))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict()
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(wording.taken_at().as_str())
    }
}

culprit_check_kit::diagnose!(TuningCheck<'_>);

fn tuning_decision(key: impl Into<String>, kind: SubjectKind, name: impl Into<String>) -> Decision<()> {
    let mut result = decision((), key, kind, name);
    result.facts.focuses_plan_view = true;
    result
}

fn with_case<C>(value: Decision<()>, case: C) -> Decision<C> {
    Decision {
        case,
        subject_key: value.subject_key,
        subject: value.subject,
        evidence: value.evidence,
        facts: value.facts,
        rate_basis: value.rate_basis,
        tense: value.tense,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexAction {
    Create,
    Drop,
}

impl TuningRecommendation {
    fn index_action(&self) -> Option<(IndexAction, &RecommendedIndex)> {
        let index = self.index.as_ref()?;
        if self.kind.eq_ignore_ascii_case("CreateIndex") {
            Some((IndexAction::Create, index))
        } else if self.kind.eq_ignore_ascii_case("DropIndex") {
            Some((IndexAction::Drop, index))
        } else {
            None
        }
    }
}

fn create_index_subject_key(table: &str, columns: &[String]) -> String {
    format!("create-index:{}", culprit_check_kit::index_columns_subject_key(table, columns))
}

fn drop_index_subject_key(table: &str, index: &str) -> String {
    format!("drop-index:{table}.{index}")
}

pub fn recommended_create<'a>(
    tuning: &'a TuningAdvice,
    schema: &str,
    table: &str,
    keys: &[String],
) -> Option<&'a TuningRecommendation> {
    tuning.recommendations.iter().find(|r| {
        let Some((IndexAction::Create, index)) = r.index_action() else { return false };
        waiting(r) && matches_create(index, schema, table, keys.iter().map(String::as_str))
    })
}

/// The optimizer and Azure describe the same request in either direction.
fn matches_create<'a>(
    index: &RecommendedIndex,
    schema: &str,
    table: &str,
    keys: impl Clone + Iterator<Item = &'a str>,
) -> bool {
    !index.columns.is_empty()
        && index.schema.eq_ignore_ascii_case(schema)
        && index.table.eq_ignore_ascii_case(table)
        && culprit_check_kit::index_findings::same_key_set(keys, &index.columns)
}

fn query_refs<'a>(queries: impl IntoIterator<Item = &'a QueryStat>) -> Vec<QueryRef> {
    queries.into_iter().map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None }).collect()
}

fn score_for_share(share: f64) -> f64 {
    share.clamp(0.0, 1.0).sqrt() * 100.0
}

/// What SQL Server's own tuning state establishes, one finding each.
pub struct TuningCase<'s> {
    database: &'s str,
    server: ResolvedServer<'s>,
    manage: Option<&'s QueryStoreScope>,
    read_write: bool,
    finding: TuningFinding<'s>,
    permission: TuningPermission,
    metric_keys: Vec<MetricKey>,
}

#[derive(Clone, Copy)]
enum TuningPermission {
    Native,
    UnknownPlanScope,
    PrimaryConnectionRequired,
}

/// Advice authority is selected with the native facts, before wording a finding.
enum TuningFinding<'s> {
    /// Azure SQL's recommendation to create an index nothing else has.
    CreateIndex(CreateIndex<'s>),
    /// Azure SQL's recommendation to drop an index nothing else flags.
    DropIndex(DropIndex<'s>),
    /// A plan SQL Server recommends forcing, waiting for someone to apply it.
    ForcePlan(ForcePlan<'s>),
    /// A forced plan SQL Server could not use.
    ForcingFails(ForcingFails<'s>),
    /// A forced plan that scans a table an index could seek.
    ForcedScan(ForcedScan<'s>),
    /// The forced plans that apply.
    ForcedPlans(ForcedPlans<'s>),
    /// A Query Store hint SQL Server could not apply.
    HintFails(&'s QueryHint),
    /// Automatic plan correction set on, but not running.
    CorrectionNotRunning(&'s AutomaticTuningOption),
    /// Automatic plan correction off while this many plan fixes wait.
    CorrectionOff(usize),
}

/// A plan-forcing recommendation still waiting to be applied.
struct ForcePlan<'s> {
    r: &'s TuningRecommendation,
    query_id: &'s str,
    plan_id: &'s str,
    query: Option<&'s QueryStat>,
    /// The time the query took in the window, where it is among its statements.
    impact: Option<QueryImpact>,
    severity: Severity,
    /// Not among the window's statements, and Query Store says it hasn't run for over a day: (seconds, last run).
    gone: Option<(f64, &'s str)>,
    /// Automatic plan correction is on: what forcing by hand means then, instead of advice to turn it on.
    correcting: bool,
}

/// A forced plan SQL Server could not use, and why.
struct ForcingFails<'s> {
    plan: &'s ForcedPlan,
    query: Option<&'s QueryStat>,
    hint: Option<FailureHint>,
    gone: Option<(f64, &'s str)>,
    severity: Severity,
}

/// A day or more between `last` and the end of the scan's data, as (seconds, `last`).
fn quiet_since<'a>(
    workload: Option<&Workload>,
    selected: QueryMatch<usize>,
    last: Option<&'a str>,
) -> Option<(f64, &'a str)> {
    // Duplicate peers prove neither that a statement is absent nor when it last ran.
    if !matches!(selected, QueryMatch::Missing) {
        return None;
    }
    let last = last?;
    let end = workload?.window_end.as_deref().and_then(format::epoch_seconds)?;
    let silence = end - format::epoch_seconds(last)?;
    (silence >= 86_400.0).then_some((silence, last))
}

/// Waiting for someone to apply it. SQL Server applied the others itself (Verifying, Success) or let them go
/// (Reverted, Expired): a plan it forced shows among the forced plans instead.
fn waiting(r: &TuningRecommendation) -> bool {
    r.state.as_deref().is_none_or(|s| matches!(s.to_ascii_lowercase().as_str(), "active" | "pending"))
}

fn tuning_cases<'s>(input: &ScanInput<'s, '_>) -> Vec<TuningCase<'s>> {
    let ScanInput { tuning, workload, .. } = *input;
    let mut out: Vec<_> = index_advice::cases(input).collect();
    let rows = workload.map(|w| w.queries.as_slice()).unwrap_or_default();
    let positions = std::cell::LazyCell::new(|| QueryPositions::new(rows.iter().map(|query| query.id.as_str())));
    let query_at = |position: usize| &rows[position];

    for r in tuning.recommendations.iter().filter(|r| waiting(r)) {
        let (Some(query_id), Some(plan_id)) = (&r.query_id, &r.recommended_plan_id) else { continue };
        let selected = positions.selection(query_id);
        let query = selected.unique().map(query_at);
        let impact = query.and_then(|q| input.impact(q));
        out.push(TuningFinding::ForcePlan(ForcePlan {
            r,
            query_id,
            plan_id,
            query,
            severity: match &impact {
                Some(impact) => impact.severity,
                // SQL Server recommends from about ten seconds of estimated CPU saved: with no time in the window
                // behind it (the query is outside the top statements, or newer), it is Low until the workload shows
                // the time.
                None => Severity::Low,
            },
            impact,
            // Not among the window's queries, and Query Store says it hasn't run for over a day: most likely a
            // deploy replaced the statement, and the advice is about code that is gone.
            gone: quiet_since(workload, selected, r.last_execution.as_deref()),
            // Turning automatic plan correction on is advice only where it is off: on, it applies its own
            // recommendations, and forcing by hand is what the note says it is.
            correcting: input.correcting == Some(true),
        }));
    }

    for p in tuning.forced_plans.iter().filter(|p| p.failures.is_finite() && p.failures > 0.0) {
        let selected = positions.selection(&p.query_id);
        let query = selected.unique().map(query_at);
        out.push(TuningFinding::ForcingFails(ForcingFails {
            plan: p,
            query,
            hint: p.last_failure_reason.as_deref().and_then(FailureHint::of),
            gone: quiet_since(workload, selected, p.last_execution.as_deref()),
            severity: if p.failures >= 100.0 { Severity::Medium } else { Severity::Low },
        }));
    }

    // Forced plans that apply: SQL Server runs each as it is, also after an index is added or the data grows.
    let mut kept: Vec<Forced<'_>> = Vec::new();
    for p in tuning.forced_plans.iter().filter(|p| p.failures == 0.0) {
        let selected = positions.selection(&p.query_id);
        let indexed = selected.unique().map(|position| (position, query_at(position)));
        let applied = tuning.recommendations.iter().find(|r| {
            r.query_id.as_deref() == Some(p.query_id.as_str())
                && r.recommended_plan_id.as_deref() == Some(p.plan_id.as_str())
        });
        let automatic = p.forcing.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("AUTO"))
            || applied.is_some_and(|r| !waiting(r));
        let forced_at = applied.and_then(|r| r.applied_at.as_deref());
        let how = match automatic {
            true => Forcing::Automatic(forced_at),
            false if p.forcing.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("MANUAL")) => Forcing::Hand,
            false => Forcing::Unknown,
        };
        let forced_scan = indexed.and_then(|(position, query)| {
            let scan = forced_plans::seekable_scan(input, position, query, &p.plan_id)?;
            Some(ForcedScan::of(p, query, how, forced_at, scan, input.impact(query)?))
        });
        match forced_scan {
            Some(scan) => out.push(TuningFinding::ForcedScan(scan)),
            None => kept.push(Forced {
                plan: p,
                query: indexed.map(|(_, query)| query),
                how,
                quiet: quiet_since(workload, selected, p.last_execution.as_deref()).map(|(_, last)| last),
            }),
        }
    }
    if !kept.is_empty() {
        // Automatic plan correction keeps checking the plans it forced and unforces one that turns out slower, while
        // it is on; a plan forced by hand (or once it's off) stays forced until someone unforces it.
        let correcting = input.correcting == Some(true);
        out.push(TuningFinding::ForcedPlans(ForcedPlans { kept, correcting }));
    }

    for h in tuning.hints.iter().filter(|h| h.failures.is_finite() && h.failures > 0.0) {
        out.push(TuningFinding::HintFails(h));
    }

    if let Some(plan) = tuning.plan_correction_option()
        && let Some(actual_on) = input.correcting
    {
        let desired_on = plan.desired.eq_ignore_ascii_case("ON");
        let waiting_fixes = tuning
            .recommendations
            .iter()
            .filter(|r| waiting(r) && r.recommended_plan_id.is_some())
            .filter_map(|r| r.query_id.as_deref())
            .collect::<BTreeSet<_>>()
            .len();
        if desired_on && !actual_on {
            out.push(TuningFinding::CorrectionNotRunning(plan));
        } else if !actual_on && waiting_fixes > 0 {
            out.push(TuningFinding::CorrectionOff(waiting_fixes));
        }
    }
    out.into_iter()
        .map(|finding| {
            let plan_fact = matches!(
                &finding,
                TuningFinding::ForcePlan(_)
                    | TuningFinding::ForcingFails(_)
                    | TuningFinding::ForcedScan(_)
                    | TuningFinding::ForcedPlans(_)
            );
            let configuration =
                matches!(&finding, TuningFinding::CorrectionNotRunning(_) | TuningFinding::CorrectionOff(_));
            let permission = if plan_fact && workload.is_none() {
                TuningPermission::UnknownPlanScope
            } else if (plan_fact || configuration) && input.manage.is_none() {
                TuningPermission::PrimaryConnectionRequired
            } else {
                TuningPermission::Native
            };
            TuningCase {
                server: input.server,
                database: &input.fields.server.database,
                manage: input.manage,
                read_write: input.read_write,
                finding,
                permission,
                metric_keys: Vec::new(),
            }
        })
        .collect()
}

/// A query's handle, or "query 123" for one that isn't among the window's statements.
fn statement(query: Option<&QueryStat>, id: &str) -> String {
    query.map(|query| handle(query).words()).unwrap_or_else(|| t!("check.tuning_advice.query", query = id))
}

/// The statement isn't in the window and hasn't run for a day: most likely a deploy replaced it, and the advice is
/// about code that is gone.
fn gone_decision(d: &mut Decision<()>, last: &str, score: f64) {
    d.evidence.inactive = true;
    d.evidence.impact.score = ScoreBasis::Explicit(score * 0.25);
    d.evidence.last_seen = culprit_model::UtcInstant::parse(last).ok();
}

fn gone_caveat(query_id: &str, (silence, last): (f64, &str)) -> String {
    t!(
        "check.tuning_advice.caveat.not_run_since",
        query = query_id,
        last = last.get(..16).unwrap_or(last).replace('T', " "),
        silence = format::duration(silence * 1000.0)
    )
}

fn force_plan_decision(p: &ForcePlan<'_>) -> Decision<()> {
    let mut d = tuning_decision(format!("force:{}", p.query_id), SubjectKind::Query, p.query_id);
    let r = p.r;
    if let Some(impact) = &p.impact {
        d.evidence.impact.score = ScoreBasis::DatabaseTimeShare(impact.share);
        d.evidence.impact.db_time_share = Some(impact.share);
        d.evidence.impact.time_ms_per_day = impact.per_day_ms;
    }
    if let Some(gain) = r.estimated_gain.filter(|gain| gain.is_finite()) {
        d.evidence.metrics.push(metric(key!("check.tuning_advice.metric.cpu_saved"), gain, Unit::Ratio));
    }
    d.evidence.metrics.push(text_metric(key!("check.tuning_advice.metric.recommended_plan"), p.plan_id));
    if let Some(bad) = &r.regressed_plan_id {
        d.evidence.metrics.push(text_metric(key!("check.tuning_advice.metric.current_plan"), bad));
    }
    d.facts.recommended_plan = Some(FindingPlanRecommendation {
        plan: p.plan_id.into(),
        cpu_saved_share: r.estimated_gain.filter(|gain| gain.is_finite()),
    });
    if let Some(query) = p.query {
        d.evidence.queries = query_refs([query]);
    } else if let Some((_, last)) = p.gone {
        let score = p.impact.as_ref().map_or_else(|| base_score(p.severity), |impact| score_for_share(impact.share));
        gone_decision(&mut d, last, score);
    }
    d
}

fn verification_command(sql: AdviceSql) -> Option<String> {
    sql.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).ok()
}

fn force_plan_words(p: &ForcePlan<'_>, sql: Option<AdviceSql>, undo: Option<AdviceSql>) -> Words {
    let ForcePlan { r, query_id, plan_id, query, .. } = p;
    let gain = r.estimated_gain.filter(|gain| gain.is_finite());
    // SQL Server's gain compares the two plans' average CPU per run, not their duration.
    let mut f = Words {
        title: t!(
            "check.tuning_advice.force.title",
            plan = *plan_id,
            statement = statement(*query, query_id),
            gained = if gain.is_some() { "yes" } else { "no" },
            gain = gain.map(format::percent).unwrap_or_default()
        ),
        ..Words::default()
    };
    f.summary = [
        t!(
            "check.tuning_advice.force.summary",
            query = *query_id,
            from = r.regressed_plan_id.as_deref().unwrap_or("?"),
            plan = *plan_id,
            dated = if r.valid_since.is_some() { "yes" } else { "no" },
            since = r
                .valid_since
                .as_deref()
                .map(|s| s.replace('T', " ").trim_end_matches('Z').to_string())
                .unwrap_or_default()
        ),
        if r.error_prone {
            t!("check.tuning_advice.force.error_prone")
        } else {
            t!("check.tuning_advice.force.reversible")
        },
    ]
    .join(" ");
    if let Some(impact) = &p.impact {
        f.impact_label = format::database_time_share(impact.share);
        f.impact_label_key = key!("support.impact.share").into();
    } else {
        f.impact_label = t!("check.tuning_advice.force.impact");
    }
    if let Some(gone) = p.gone.filter(|_| query.is_none()) {
        f.caveats.push(gone_caveat(query_id, gone));
    }
    let automatic = match p.correcting {
        true => t!("check.tuning_advice.hand_forcing_note"),
        false => t!("check.tuning_advice.force.fix_turn_on_correction"),
    };
    f.fix = Some(Fix {
        summary: [t!("check.tuning_advice.force.fix"), automatic].join(" "),
        sql: sql.map(SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.force.verify", query = *query_id, plan = *plan_id)];
    if let Some(sql) = undo.and_then(verification_command) {
        f.verify.push(t!("check.tuning_advice.force.verify_undo", sql = sql));
    }
    f
}

fn forcing_fails_decision(failing: &ForcingFails<'_>) -> Decision<()> {
    let p = failing.plan;
    let mut d = tuning_decision(format!("forced-failing:{}", p.query_id), SubjectKind::Query, &p.query_id);
    let score = base_score(failing.severity) + p.failures.log10().max(0.0);
    d.evidence.impact.score = ScoreBasis::Explicit(score);
    d.evidence.metrics = vec![
        metric(key!("check.tuning_advice.metric.forcing_failures"), p.failures, Unit::Count),
        text_metric(key!("check.tuning_advice.metric.last_reason"), p.last_failure_reason.clone().unwrap_or_default()),
    ];
    if let Some(query) = failing.query {
        d.evidence.queries = query_refs([query]);
    } else if let Some((_, last)) = failing.gone {
        gone_decision(&mut d, last, score);
    }
    d
}

fn forcing_fails_words(failing: &ForcingFails<'_>, sql: Option<AdviceSql>) -> Words {
    use culprit_model::i18n::{Message, MessageValue};

    let p = failing.plan;
    let mut f = Words::default();
    let reason_value = match p.last_failure_reason.as_deref() {
        Some(raw) => super::FailureReason::classify(raw).to_message_value(),
        None => MessageValue::Message(Box::new(culprit_model::message!("check.tuning_advice.unknown_reason"))),
    };
    let count = format::count(p.failures);
    let title_message = culprit_model::message!(
        "check.tuning_advice.forcing_fails.title",
        statement = statement(failing.query, &p.query_id),
        n = p.failures,
        count = MessageValue::Count(p.failures),
        reason = reason_value.clone()
    );
    f.title = title_message.render();
    // The hint is its own sentence; without one, the summary ends where it did.
    let summary_main = culprit_model::message!(
        "check.tuning_advice.forcing_fails.summary",
        plan = MessageValue::Digits(p.plan_id.clone()),
        query = MessageValue::Digits(p.query_id.clone()),
        n = p.failures,
        count = MessageValue::Count(p.failures),
        reason = reason_value.clone()
    );
    let summary_hint = failing.hint.map(FailureHint::said_message).unwrap_or_else(|| Message::from(""));
    let summary_message = Message::sequence(vec![summary_main, summary_hint], " ");
    f.summary = summary_message.render();
    f.impact_label = t!("check.tuning_advice.forcing_fails.impact", n = p.failures, count = &count);
    f.metric_texts = vec![None, Some(reason_value.render_text())];
    if matches!(reason_value, MessageValue::EngineError(_)) {
        f.messages.title = Some(title_message);
        f.messages.summary = Some(summary_message);
        f.messages.metric_texts.insert(1, reason_value);
    }
    if let Some(gone) = failing.gone.filter(|_| failing.query.is_none()) {
        f.caveats.push(gone_caveat(&p.query_id, gone));
    }
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.forcing_fails.fix"),
        sql: sql.map(SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.forcing_fails.verify", plan = &p.plan_id)];
    f
}

fn hint_fails_decision(h: &QueryHint) -> Decision<()> {
    let subject_id = match &h.scope {
        QueryStoreScope::ReplicaGroup { id } => format!("hint-failing:{}:replica:{id}", h.query_id),
        QueryStoreScope::Local => format!("hint-failing:{}", h.query_id),
        QueryStoreScope::Unknown => format!("hint-failing:{}:unknown:{}", h.query_id, h.hint_id),
    };
    tuning_decision(subject_id, SubjectKind::Query, &h.query_id)
}

fn hint_fails_words(h: &QueryHint, read_write: bool) -> Words {
    use culprit_model::i18n::MessageValue;

    let mut f = Words::default();
    let reason_value = match h.last_failure_reason.as_deref() {
        Some(raw) => super::FailureReason::classify(raw).to_message_value(),
        None => MessageValue::Message(Box::new(culprit_model::message!("check.tuning_advice.unknown_reason"))),
    };
    let count = format::count(h.failures);
    let title_message = culprit_model::message!(
        "check.tuning_advice.hint_fails.title",
        query = MessageValue::Digits(h.query_id.clone()),
        n = h.failures,
        count = MessageValue::Count(h.failures),
        reason = reason_value.clone()
    );
    f.title = title_message.render();
    if matches!(reason_value, MessageValue::EngineError(_)) {
        f.messages.title = Some(title_message);
    }
    f.summary = t!(
        "check.tuning_advice.hint_fails.summary",
        hint = h.hint.trim(),
        query = &h.query_id,
        n = h.failures,
        count = &count
    );
    f.impact_label = t!("check.tuning_advice.hint_fails.impact", n = h.failures, count = &count);
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.hint_fails.fix"),
        sql: read_write.then(|| h.scope.clear_hints(&h.query_id)).flatten().map(SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.hint_fails.verify")];
    match &h.scope {
        QueryStoreScope::ReplicaGroup { id } => {
            f.caveats.push(t!("check.tuning_advice.hint_fails.replica", group = id))
        }
        QueryStoreScope::Unknown => f.caveats.push(t!("check.tuning_advice.hint_fails.unknown_scope")),
        QueryStoreScope::Local => {}
    }
    f
}

fn correction_decision(severity: Severity, extra_score: f64) -> Decision<()> {
    let mut d = tuning_decision("automatic-plan-correction", SubjectKind::Setting, TuningAdvice::PLAN_CORRECTION);
    d.evidence.impact.score = ScoreBasis::Explicit(base_score(severity) + extra_score);
    d
}

fn database_action(database: &str, action: culprit_model::AdviceFragment) -> SuggestedSql {
    let mut statement = AdviceSql::builder();
    statement
        .fragment(sql::ALTER_DATABASE)
        .sensitive(SensitiveKind::DatabaseName, database, AdviceIdentifierQuote::Engine)
        .fragment(action);
    SuggestedSql::advice(statement.build())
}

fn correction_not_running_words(plan: &AutomaticTuningOption, database: &str, authorized: bool) -> Words {
    use culprit_model::i18n::MessageValue;

    let mut f = Words { impact_label: t!("common.impact.setting"), ..Words::default() };
    f.title = t!("check.tuning_advice.correction_not_running.title");
    let reason_value = match plan.reason.as_deref() {
        Some(raw) => super::AutomaticTuningReason::classify(raw).to_message_value(),
        None => MessageValue::Text(String::new()),
    };
    let summary_message = culprit_model::message!(
        "check.tuning_advice.correction_not_running.summary",
        actual = &plan.actual,
        reasoned = MessageValue::keyword(if plan.reason.is_some() { "yes" } else { "no" }),
        reason = reason_value.clone()
    );
    f.summary = summary_message.render();
    if matches!(reason_value, MessageValue::EngineError(_)) {
        f.messages.summary = Some(summary_message);
    }
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.correction_not_running.fix"),
        sql: authorized.then(|| database_action(database, sql::RESUME_QUERY_STORE)),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.correction_not_running.verify")];
    f
}

fn correction_off_words(waiting: usize, database: &str, authorized: bool) -> Words {
    let mut f = Words { impact_label: t!("common.impact.setting"), ..Words::default() };
    f.title = t!("check.tuning_advice.correction_off.title");
    f.summary =
        t!("check.tuning_advice.correction_off.summary", n = waiting, count = format::digits(waiting.to_string()));
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.correction_off.fix"),
        sql: authorized.then(|| database_action(database, sql::AUTO_FORCE_GOOD_PLAN)),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.correction_off.verify")];
    f
}

fn tuning_evidence(mut case: TuningCase<'_>) -> Decision<TuningCase<'_>> {
    let mut result = match &case.finding {
        TuningFinding::CreateIndex(create) => index_advice::create_index_evidence(create),
        TuningFinding::DropIndex(drop) => index_advice::drop_index_evidence(drop),
        TuningFinding::ForcePlan(plan) => force_plan_decision(plan),
        TuningFinding::ForcingFails(plan) => forcing_fails_decision(plan),
        TuningFinding::ForcedScan(plan) => forced_plans::forced_scan_decision(plan),
        TuningFinding::ForcedPlans(plans) => forced_plans::forced_plans_decision(plans, case.database),
        TuningFinding::HintFails(hint) => hint_fails_decision(hint),
        TuningFinding::CorrectionNotRunning(_) => correction_decision(Severity::Medium, 0.0),
        TuningFinding::CorrectionOff(_) => correction_decision(Severity::Low, 4.0),
    };
    result.facts.fix_kind = match &case.finding {
        TuningFinding::ForcePlan(plan)
            if case.manage.is_some_and(|scope| scope.can_target_plan(plan.query_id, plan.plan_id)) =>
        {
            Some(FixActionKind::PinPlan)
        }
        TuningFinding::ForcingFails(plan)
            if case.manage.is_some_and(|scope| scope.can_target_plan(&plan.plan.query_id, &plan.plan.plan_id)) =>
        {
            Some(FixActionKind::PinPlan)
        }
        TuningFinding::ForcedScan(plan)
            if case.manage.is_some_and(|scope| scope.can_target_plan(&plan.plan.query_id, &plan.plan.plan_id)) =>
        {
            Some(FixActionKind::PinPlan)
        }
        TuningFinding::CorrectionNotRunning(_) | TuningFinding::CorrectionOff(_) if case.manage.is_some() => {
            Some(FixActionKind::ChangeSetting)
        }
        _ => result.facts.fix_kind,
    };
    case.metric_keys = result.evidence.metrics.iter().filter_map(|metric| metric.key.clone()).collect();
    with_case(result, case)
}

impl<'a> TuningCase<'a> {
    fn command(&self, command: PlanCommand, query: &str, plan: &str) -> Option<AdviceSql> {
        self.manage?.force_command(command, query, plan)
    }

    fn verdict(&self) -> Verdict {
        match &self.finding {
            TuningFinding::CreateIndex(create) => index_advice::create_index_verdict(create),
            TuningFinding::DropIndex(drop) => index_advice::drop_index_verdict(drop),
            TuningFinding::ForcePlan(plan) => verdict(Category::Queries, plan.severity, Confidence::High),
            TuningFinding::ForcingFails(plan) => verdict(Category::Queries, plan.severity, Confidence::High),
            TuningFinding::ForcedScan(plan) => verdict(Category::Queries, plan.impact.severity, Confidence::Medium),
            TuningFinding::ForcedPlans(_) => Verdict {
                actionability: Actionability::Information,
                ..verdict(Category::Queries, Severity::Low, Confidence::High)
            },
            TuningFinding::HintFails(_) => verdict(Category::Queries, Severity::Low, Confidence::High),
            TuningFinding::CorrectionNotRunning(_) => {
                verdict(Category::Configuration, Severity::Medium, Confidence::High)
            }
            TuningFinding::CorrectionOff(_) => verdict(Category::Configuration, Severity::Low, Confidence::Medium),
        }
    }

    fn words(&self, taken_at: &str) -> Words {
        let mut words = match &self.finding {
            TuningFinding::CreateIndex(create) => index_advice::create_index_words(create, taken_at, self.server),
            TuningFinding::DropIndex(drop) => index_advice::drop_index_words(drop, taken_at),
            TuningFinding::ForcePlan(plan) => force_plan_words(
                plan,
                self.command(PlanCommand::Force, plan.query_id, plan.plan_id),
                self.command(PlanCommand::Unforce, plan.query_id, plan.plan_id),
            ),
            TuningFinding::ForcingFails(plan) => {
                forcing_fails_words(plan, self.command(PlanCommand::Unforce, &plan.plan.query_id, &plan.plan.plan_id))
            }
            TuningFinding::ForcedScan(plan) => forced_plans::forced_scan_words(
                plan,
                taken_at,
                self.command(PlanCommand::Unforce, &plan.plan.query_id, &plan.plan.plan_id),
                self.command(PlanCommand::Force, &plan.plan.query_id, &plan.plan.plan_id),
            ),
            TuningFinding::ForcedPlans(plans) => {
                let commands = plans
                    .kept
                    .iter()
                    .take(forced_plans::FORCED_LISTED)
                    .filter_map(|row| self.command(PlanCommand::Unforce, &row.plan.query_id, &row.plan.plan_id))
                    .map(|statement| AdviceSql::from_fragment(sql::COMMENT).concat(statement));
                let sql = AdviceSql::join(commands, sql::NEWLINE)
                    .map(|statements| AdviceSql::from_fragment(sql::FORCED_PLAN_GUIDANCE).concat(statements));
                forced_plans::forced_plans_words(plans, taken_at, sql)
            }
            TuningFinding::HintFails(hint) => hint_fails_words(hint, self.read_write),
            TuningFinding::CorrectionNotRunning(plan) => {
                correction_not_running_words(plan, self.database, self.manage.is_some())
            }
            TuningFinding::CorrectionOff(waiting) => {
                correction_off_words(*waiting, self.database, self.manage.is_some())
            }
        };
        words.metric_labels = self.metric_keys.iter().map(|key| culprit_model::i18n::t(key.as_str(), &[])).collect();
        match self.permission {
            TuningPermission::UnknownPlanScope => {
                words.caveats.push(t!("check.tuning_advice.plan_scope.unqualified"));
                words.fix =
                    Some(Fix { summary: t!("check.tuning_advice.plan_scope.investigation"), sql: None, cost: None });
                words.verify = vec![t!("check.tuning_advice.plan_scope.verify")];
            }
            TuningPermission::PrimaryConnectionRequired => {
                words.caveats.push(t!("common.query_store.primary_configuration"));
            }
            TuningPermission::Native => {}
        }
        words
    }
}
