//! Establish portable plan warning findings from admitted statements and their owner evidence.

use std::sync::Arc;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue,
    Scan, ScoreBasis, Tense, Verdict, Wording, Words,
    evidence::{Requirement, complete_workload, query_stopped},
    plan_warnings::{NativeNotice, WarningAuthority},
    statement_handle::{Handle, capitalize},
    workload_finding::{QueryImpact, number, query_impact, severity_for_statement_share},
};
use culprit_model::{
    Capability, CheckId, EngineOwners, EngineRefusal, Fix, MetricKey, Result, Severity, Unit, WorkloadKind,
    engine_owners::SharedEvidence,
    finding::{
        Actionability, AdviceDisposition, Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts,
        QueryRef, Subject, SubjectKind, WorkloadDependency,
    },
    format, key,
    plan::{PlanInsight, PlanWarning},
    t,
    workload::{QueryStat, Workload},
};

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WarningRead {
    pub position: usize,
    pub step: Option<u32>,
    pub evidence: WarningEvidence,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WarningEvidence {
    Native(NativeNotice),
    Spill(SharedEvidence<SpillNotice>),
    Join { cheap: bool },
    MissingStatistics,
}

/// Keep the admitted plan insights together as they pass from the check input to the finding.
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SpillNotice {
    minor: bool,
    insight: Option<PlanInsight>,
    feedback: Option<PlanInsight>,
}

impl WarningEvidence {
    pub fn spill(minor: bool, insight: Option<PlanInsight>, feedback: Option<PlanInsight>) -> Self {
        Self::Spill(SharedEvidence(Arc::new(SpillNotice { minor, insight, feedback })))
    }
}

pub struct PlanWarningsDiagnosis {
    decl: CheckDecl,
    readings: Contributed<Vec<WarningRead>>,
    handle: fn(&QueryStat) -> Handle,
}

impl PlanWarningsDiagnosis {
    pub fn bind(id: CheckId, readings: Contributed<Vec<WarningRead>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let mut decl = CheckDecl::new(id, Category::Queries);
        decl.applicability = Applicability::Where(|owner| owner.spec().check_support().query_plans_or_regression);
        decl.capabilities = &[Capability::QueryPlans];
        decl.explains_elapsed_time = Some(ElapsedTimeExplanation::AtOwnSeverity);
        decl.requires = &[Requirement::Observed(|scan| {
            let fields = scan.base().fields();
            fields.workload.as_ref().is_some_and(|workload| {
                complete_workload(workload, &fields.sources)
                    && workload.queries.iter().any(|query| query.plan.is_some())
            })
        })];
        Self { decl, readings, handle }
    }
}

pub struct WarningCase<'s> {
    query: &'s QueryStat,
    impact: QueryImpact,
    workload: &'s Workload,
    warned: Warning,
    authority: WarningAuthority,
    subject_key: String,
    steps: Vec<(&'s QueryStat, Option<u32>)>,
    severity: Severity,
    past: bool,
    shared: Option<Shared>,
}

enum Warning {
    Native(NativeNotice),
    Spill(SharedEvidence<SpillNotice>),
    Join(JoinCondition),
    MissingStatistics,
}

struct Shared {
    impact: QueryImpact,
    queries: usize,
    stopped: bool,
}

impl Diagnosis for PlanWarningsDiagnosis {
    type Case<'s> = WarningCase<'s>;
    fn declaration(&self) -> &CheckDecl {
        &self.decl
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let complete = complete_workload(workload, &fields.sources);
        let mut merged: Vec<WarningCase<'s>> = Vec::new();
        for row in readings {
            let query = workload.queries.get(row.position).ok_or(EngineRefusal::InvalidSource)?;
            let impact = query_impact(workload, &[query]).expect("one query has an impact");
            if impact.share < 0.005 {
                continue;
            }
            let (warned, authority) = match &row.evidence {
                WarningEvidence::Native(notice) => (Warning::Native(notice.clone()), notice.warning().meaning()),
                WarningEvidence::Spill(notice) => (
                    Warning::Spill(notice.clone()),
                    authority(PlanWarning::Spill, !notice.0.minor, false, Confidence::High),
                ),
                WarningEvidence::Join { cheap } => {
                    let join = join_condition(&query.text);
                    let authority = authority(
                        PlanWarning::NoJoinPredicate,
                        join == JoinCondition::Missing,
                        join == JoinCondition::Present && *cheap,
                        Confidence::Medium,
                    );
                    (Warning::Join(join), authority)
                }
                WarningEvidence::MissingStatistics => (
                    Warning::MissingStatistics,
                    authority(PlanWarning::MissingStatistics, false, true, Confidence::Medium),
                ),
            };
            let severity = if authority.grades_elapsed {
                severity_for_statement_share(workload, &[query], impact.share)
            } else {
                Severity::Low
            };
            let subject_key = authority
                .subject_key
                .clone()
                .unwrap_or_else(|| format!("{}:{}", query.id, warning_key(authority.warning)));
            let past = query_stopped(workload, query, complete).is_some();
            if let Some(case) = merged.iter_mut().find(|case| case.subject_key == subject_key) {
                if authority.confidence == Confidence::High && case.authority.confidence != Confidence::High {
                    case.severity = case.severity.max(severity);
                    case.query = query;
                    case.impact = impact;
                    case.warned = warned;
                    case.authority = authority;
                    case.past = past;
                }
                if !case.steps.iter().any(|(previous, _)| previous.id == query.id) {
                    case.steps.push((query, row.step));
                }
            } else {
                merged.push(WarningCase {
                    query,
                    impact,
                    workload,
                    warned,
                    authority,
                    subject_key,
                    steps: vec![(query, row.step)],
                    severity,
                    past,
                    shared: None,
                });
            }
        }
        for case in merged.iter_mut().filter(|case| case.steps.len() > 1) {
            let queries = case.steps.iter().filter_map(|(query, _)| workload.query(&query.id)).collect::<Vec<_>>();
            let Some(impact) = query_impact(workload, &queries) else {
                continue;
            };
            if case.authority.confidence == Confidence::High {
                case.severity = case.severity.max(severity_for_statement_share(workload, &queries, impact.share));
            }
            let stopped = queries.iter().all(|query| query_stopped(workload, query, complete).is_some());
            case.shared = Some(Shared { impact, queries: queries.len(), stopped });
        }
        Ok(merged.into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: self.decl.category,
            severity: case.severity,
            confidence: case.authority.confidence,
            actionability: if case.authority.informational { Actionability::Information } else { Default::default() },
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self.handle)
    }
}

culprit_check_kit::diagnose!(PlanWarningsDiagnosis);

fn authority(
    warning: PlanWarning,
    grades_elapsed: bool,
    informational: bool,
    confidence: Confidence,
) -> WarningAuthority {
    WarningAuthority { warning, subject: None, subject_key: None, grades_elapsed, informational, confidence }
}

fn metrics(case: &WarningCase<'_>) -> Vec<MetricEvidence> {
    let share_metric =
        MetricEvidence { key: None, value: MetricValue::Number { value: case.impact.share, unit: Unit::Ratio } };
    let mut metrics = if let Some(shared) = &case.shared {
        let mut numbers = vec![
            number(key!("common.metric.share_of_db_time"), shared.impact.share, Unit::Ratio),
            number(key!("common.metric.queries_affected"), shared.queries as f64, Unit::Count),
        ];
        if let Some(ms) = shared.impact.per_day_ms {
            numbers.push(number(key!("common.metric.db_time_per_day"), ms, Unit::Ms));
        }
        if case.workload.kind() == Some(WorkloadKind::SlowLog) {
            numbers.push(share_metric);
        }
        numbers
    } else {
        vec![share_metric, number(key!("common.metric.average_duration"), case.query.mean_time_ms, Unit::Ms)]
    };
    match &case.warned {
        Warning::Native(notice) => metrics.extend(notice.warning().metrics()),
        Warning::Spill(notice) => metrics.extend(notice.0.feedback.iter().map(|feedback| MetricEvidence {
            key: Some(
                MetricKey::parse(key!("check.plan_warnings.metric.memory_feedback")).expect("declared metric key"),
            ),
            value: MetricValue::Text(feedback.title.clone()),
        })),
        _ => {}
    }
    metrics
}

fn decision(case: WarningCase<'_>) -> Decision<WarningCase<'_>> {
    let subject = case.authority.subject.as_ref().map_or_else(
        || Subject { kind: SubjectKind::Query, name: case.query.id.clone() },
        |column| Subject { kind: SubjectKind::Table, name: column.clone() },
    );
    let mut facts = FindingFacts {
        focuses_plan_view: true,
        workload_dependency: Some(WorkloadDependency::CurrentStatements),
        ..Default::default()
    };
    if matches!(case.warned, Warning::Spill(_)) {
        facts.cause = Some(FindingCause::Spill);
    }
    if matches!(case.warned, Warning::Join(JoinCondition::Present)) {
        facts.advice.disposition = AdviceDisposition::NoChange;
    }
    let impact = case.shared.as_ref().map_or(&case.impact, |case| &case.impact);
    let evidence = Evidence {
        impact: ImpactEvidence {
            score: ScoreBasis::DatabaseTimeShare(impact.share),
            db_time_share: Some(impact.share),
            time_ms_per_day: impact.per_day_ms,
        },
        metrics: metrics(&case),
        queries: case
            .steps
            .iter()
            .map(|(query, step)| QueryRef { id: query.id.clone(), plan_node: *step, note: None })
            .collect(),
        ..Default::default()
    };
    let tense = if case.past { Tense::Historical } else { Tense::Current };
    Decision {
        subject_key: case.subject_key.clone(),
        subject,
        case,
        evidence,
        facts,
        tense,
        rate_basis: Default::default(),
    }
}

fn words(wording: &Wording<'_>, case: &WarningCase<'_>, handle: fn(&QueryStat) -> Handle) -> Words {
    let query = handle(case.query).words();
    let tense = if case.past { "past" } else { "present" };
    let mut f = Words::default();
    match &case.warned {
        Warning::Native(notice) => f = notice.warning().word(wording, &query, tense),
        Warning::Spill(notice) => {
            let fix = if let Some(insight) = &notice.0.insight {
                f.title = t!(
                    "check.plan_warnings.title.spill_native",
                    query = capitalize(&query),
                    observation = &insight.title
                );
                f.summary = insight.detail.to_string();
                f.verify = vec![insight.verify.to_string()];
                insight.fix.to_string()
            } else {
                f.title = t!("check.plan_warnings.title.spill", query = capitalize(&query), tense = tense);
                f.summary = t!("check.plan_warnings.summary.spill");
                f.verify = vec![t!("check.plan_warnings.verify.spill")];
                t!("check.plan_warnings.fix.spill")
            };
            if let Some(feedback) = &notice.0.feedback {
                f.summary = t!(
                    "check.plan_warnings.summary.spill_with_feedback",
                    spill = &f.summary,
                    feedback = t!("insight.memory_grant_feedback.detail")
                );
                f.metric_labels.push(t!("check.plan_warnings.metric.memory_feedback"));
                f.verify.push(feedback.verify.to_string());
            }
            f.fix = Some(Fix { summary: fix, sql: None, cost: None });
        }
        Warning::Join(join) => {
            let (title, summary, fix) = match join {
                JoinCondition::Missing => (
                    t!("check.plan_warnings.title.join_missing", query = capitalize(&query), tense = tense),
                    t!("check.plan_warnings.summary.join_missing"),
                    t!("check.plan_warnings.fix.join_missing"),
                ),
                JoinCondition::Present => (
                    t!("check.plan_warnings.title.join_dropped", query = capitalize(&query), tense = tense),
                    t!(
                        "check.plan_warnings.summary.join_dropped",
                        engine = wording.profile().server_name(wording.server())
                    ),
                    t!("check.plan_warnings.fix.join_dropped"),
                ),
                JoinCondition::CrossJoin => (
                    t!("check.plan_warnings.title.cross_join", query = capitalize(&query), tense = tense),
                    t!("check.plan_warnings.summary.cross_join"),
                    t!("check.plan_warnings.fix.cross_join"),
                ),
            };
            (f.title, f.summary) = (title, summary);
            f.fix = Some(Fix { summary: fix, sql: None, cost: None });
        }

        Warning::MissingStatistics => {
            f.title = t!("check.plan_warnings.title.statistics", query = query);
            f.summary = t!("check.plan_warnings.summary.statistics");
            f.fix = Some(Fix { summary: t!("check.plan_warnings.fix.statistics"), sql: None, cost: None });
        }
    }
    if f.verify.is_empty() {
        f.verify = vec![if case.authority.warning == PlanWarning::MissingStatistics {
            t!("check.plan_warnings.verify.statistics")
        } else {
            t!("check.plan_warnings.verify.rescan")
        }];
    }
    let slow = case.workload.kind() == Some(WorkloadKind::SlowLog);
    let share_key =
        if slow { key!("common.metric.share_of_slow_log_time") } else { key!("common.metric.share_of_db_time") };
    let mut labels = Vec::new();
    if let Some(shared) = &case.shared {
        let column = case.authority.subject.as_deref().unwrap_or(&case.query.id);
        let tense = if shared.stopped { "past" } else { "present" };
        f.title = if case.authority.confidence == Confidence::High {
            t!(
                "check.plan_warnings.title.shared_stops_seek",
                column = column,
                count = shared.queries.to_string(),
                tense = tense
            )
        } else {
            let native = match &case.warned {
                Warning::Native(notice) => notice.warning().alternate_title(column),
                _ => None,
            };
            native.unwrap_or_else(|| {
                t!(
                    "check.plan_warnings.title.shared",
                    column = column,
                    count = shared.queries.to_string(),
                    tense = tense
                )
            })
        };
        f.summary = [
            f.summary,
            t!(
                "check.plan_warnings.summary.shared",
                count = shared.queries.to_string(),
                share = format::percent(shared.impact.share)
            ),
        ]
        .join(" ");
        labels.extend([t!("common.metric.share_of_db_time"), t!("common.metric.queries_affected")]);
        if shared.impact.per_day_ms.is_some() {
            labels.push(t!("common.metric.db_time_per_day"));
        }
        if slow {
            labels.push(culprit_model::i18n::t(share_key, &[]));
        }
        f.impact_label = format::database_time_share(shared.impact.share);
        f.impact_label_key = key!("support.impact.share").to_owned();
    } else {
        labels.extend([culprit_model::i18n::t(share_key, &[]), t!("common.metric.average_duration")]);
        if slow {
            f.impact_label = t!("queries.impact.slow_log_share", share = format::percent(case.impact.share));
        } else {
            f.impact_label = format::database_time_share(case.impact.share);
            f.impact_label_key = key!("support.impact.share").to_owned();
        }
    }
    labels.append(&mut f.metric_labels);
    f.metric_labels = labels;
    f.query_notes = case.steps.iter().map(|_| Some(case.authority.warning.label())).collect();
    f
}

fn warning_key(w: PlanWarning) -> &'static str {
    match w {
        PlanWarning::ImplicitConversion => "implicit-conversion",
        PlanWarning::Spill => "spill",
        PlanWarning::NoJoinPredicate => "no-join-predicate",
        PlanWarning::MissingStatistics => "missing-statistics",
        PlanWarning::MemoryGrant => "memory-grant",
        PlanWarning::Misestimate => "misestimate",
        PlanWarning::ResidualPredicate => "residual-predicate",
    }
}

/// What a statement's text says about the join a plan made without a join predicate.
#[derive(Debug, PartialEq, Eq)]
enum JoinCondition {
    /// No ON clause, and no comparison of one table's column with another's.
    Missing,
    /// It joins its tables on a condition: the engine dropped it (both sides compared with the same value).
    Present,
    /// It asks for every combination.
    CrossJoin,
}

fn join_condition(text: &str) -> JoinCondition {
    let t = format!(" {} ", squeeze(text));
    if t.contains(" cross join ") || t.contains(" cross apply ") {
        return JoinCondition::CrossJoin;
    }
    let joins = t.matches(" join ").count();
    let ons = t.matches(" on ").count() + t.matches(" using(").count() + t.matches(" using ").count();
    if (joins > 0 && ons >= joins) || compares_two_tables(&t) {
        return JoinCondition::Present;
    }
    JoinCondition::Missing
}

/// A comparison of one table's column with another's (`o.customer_id = c.id`): an old-style join in WHERE.
fn compares_two_tables(squeezed: &str) -> bool {
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@');
    let qualifier = |side: &str| -> Option<String> {
        let (q, column) = side.rsplit_once('.')?;
        let q = q.rsplit('.').next()?;
        let starts = |s: &str| s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        (starts(q) && starts(column)).then(|| q.to_string())
    };
    squeezed.match_indices('=').any(|(at, _)| {
        let before = squeezed[..at].trim_end_matches(['<', '>', '!', ' ']);
        if squeezed[..at].ends_with(['<', '>', '!']) {
            return false;
        }
        let left: String =
            before.chars().rev().take_while(|c| name(*c)).collect::<Vec<_>>().into_iter().rev().collect();
        let right: String = squeezed[at + 1..].trim_start().chars().take_while(|c| name(*c)).collect();
        matches!((qualifier(&left), qualifier(&right)), (Some(a), Some(b)) if a != b)
    })
}

fn squeeze(text: &str) -> String {
    let lower = text.to_ascii_lowercase().replace(['`', '[', ']', '"'], "");
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.replace(" (", "(").replace("( ", "(").replace(" )", ")").replace(" . ", ".")
}
