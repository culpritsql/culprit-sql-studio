//! The `missing-index` check: Index suggestions recorded by SQL Server's optimizer, merged with each other and checked against existing indexes.

use crate::checks::indexes::*;
use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{CheckDecl, Decision, ScoreBasis, Verdict, Words, evidence::Requirement};
#[cfg(test)]
pub(crate) use culprit_core::index_filter::same_literal;
pub(crate) use culprit_core::index_filter::{compared_to, filter_equalities, is_literal};
use culprit_core::{EngineAccess, Workload};
use culprit_model::t;
use std::sync::LazyLock;

use super::kit;

const ID: &str = "missing-index";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = kit::declaration(
        ID,
        Category::Indexes,
        &[Capability::MissingIndexes],
        &[
            Requirement::Observed(|scan| !scan.base().fields().indexes.is_empty()),
            Requirement::Source(culprit_core::source_id::MISSING_INDEXES),
        ],
    );
    decl.refine_role = Some(culprit_model::finding::FindingRole::MissingIndex);
    decl.explains_elapsed_time = Some(culprit_model::finding::ElapsedTimeExplanation::Direct);
    decl
});

mod candidates;
mod parameterized;

#[cfg(test)]
pub(crate) use candidates::merge_candidates;
pub(crate) use candidates::{
    Candidate, LargeIncludes, SCAN_ROWS, asking_queries, candidate_fix_in, drop_large_includes, drop_large_includes_in,
    fits_index_filter, large_includes_in, merge_candidates_in, readable_filter, too_small_to_index, writes_per_day,
};
#[cfg(test)]
pub(crate) use parameterized::compares_to_parameter;
pub(crate) use parameterized::{Remainder, parameterized_filter};

use candidates::{
    CandidateFix, LastAsked, MEASURED_READS, Remedy, TooSmall, candidate_remedy, candidate_remedy_fix, reads_per_run,
    request_severity, too_small, too_small_words, wanted_before_window,
};
use parameterized::{LiteralFilter, literal_filter, literal_filter_finding};

pub fn missing_index_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.missing_index.info.title"),
        category: Category::Indexes,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![Capability::MissingIndexes],
        description: t!("check.missing_index.info.description"),
    }
}

check!(
    MissingIndexCheck: missing_index_info,
    decide = missing_indexes, policy = plans,
    render = missing_index_finding,
    case<'s> = IndexRequest<'s>,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(culprit_core::source_id::MISSING_INDEXES)],
);

/// What the missing-index check concludes about one of the optimizer's requests (merged with those it serves).
pub enum IndexRequest<'s> {
    /// A filtered index serves it once the queries write its filter's literal.
    Literal(LiteralFilter<'s>),
    Request(Request<'s>),
}

/// An optimizer request, and what its finding concludes.
pub struct Request<'s> {
    access: EngineAccess,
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
    actionability: Option<culprit_core::Actionability>,
    inactive: bool,
    last_seen: Option<String>,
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
    Advice { large: Option<LargeIncludes>, wide: Option<usize>, remedy: Remedy<'s> },
}

fn missing_indexes<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<IndexRequest<'s>> {
    let queries = snapshot.queries();
    merge_candidates_in(snapshot, access.id())
        .into_iter()
        .map(|c| decide(snapshot, access, queries, c, plans))
        .collect()
}

fn decide<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    queries: &'s [QueryStat],
    mut c: Candidate,
    plans: culprit_core::CheckPlans<'_>,
) -> IndexRequest<'s> {
    let keys = c.keys();
    let linked = asking_queries(queries, &c, Some(plans));
    if let Some(miss) = parameterized_filter(snapshot, &c, &linked) {
        return IndexRequest::Literal(literal_filter(snapshot, access, c, linked, miss));
    }
    let rows = snapshot.table(&c.schema, &c.table).and_then(|t| t.rows);
    let lookups = c.seeks + c.scans;
    // Asked for only before the window: history once that is a day back, otherwise said and kept active.
    let asked = wanted_before_window(snapshot, &c);
    // Asked for by statements that all stopped running: told in the past, as refine then marks it.
    let history = crate::all_stopped(snapshot, &linked) || asked.as_ref().is_some_and(LastAsked::stopped);
    let impact = query_impact(snapshot, &linked);
    let mut severity = request_severity(snapshot, &c, &linked);
    let (mut score, mut confidence) = match &impact {
        Some(impact) => {
            // What the index saves is the queries' time times the optimizer's estimate of the gain: 11% of a query at
            // 0.01% of database time is nothing to rank or raise above Low.
            let gain = (c.impact_pct / 100.0).clamp(0.0, 1.0);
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
            (score_for_share(impact.share * gain), confidence)
        }
        None => (
            (6.0 * (c.weight + 1.0).log10()).clamp(4.0, 40.0),
            if lookups >= 1000.0 { Confidence::Medium } else { Confidence::Low },
        ),
    };
    // Azure SQL weighs the same index over a longer history than the optimizer's counters, which reset on restart.
    let azure = crate::tuning::recommended_create(snapshot, &c.schema, &c.table, &keys).map(|r| r.score);
    if azure.is_some() {
        confidence = Confidence::High;
    }
    let mut actionability = None;
    let (mut inactive, mut last_seen) = (false, None);
    if let Some(a) = asked.as_ref().filter(|a| a.stopped()) {
        // An old request is history even if an associated query hash still runs with another plan.
        actionability = Some(culprit_core::Actionability::History);
        inactive = crate::all_stopped(snapshot, &linked);
        severity = Severity::Low;
        score *= 0.25;
        last_seen = Some(a.last.clone());
    }
    let shape = if too_small_to_index(snapshot, &c, &linked) {
        actionability = Some(culprit_core::Actionability::Information);
        severity = Severity::Low;
        confidence = Confidence::Medium;
        score *= 0.25;
        Shape::TooSmall(too_small(snapshot, &c, &linked, inactive))
    } else if let Some(a) = asked.as_ref().filter(|_| !inactive) {
        actionability = Some(if a.stopped() {
            culprit_core::Actionability::History
        } else {
            culprit_core::Actionability::Information
        });
        severity = Severity::Low;
        score = base_score(Severity::Low);
        Shape::Previous
    } else if inactive {
        // A request no query in the window made is history: it gets no index of its own.
        Shape::Stopped { writes: measured_writes(snapshot, &c.schema, &c.table).filter(|(writes, _)| *writes > 0.0) }
    } else {
        // Columns to include matter only for an index worth creating.
        let large = large_includes_in(snapshot, access.id(), &c.schema, &c.table, &mut c.include);
        let wide = (c.include.len() > MAX_INCLUDE).then_some(c.include.len());
        if wide.is_some() {
            c.include.clear();
        }
        let remedy = candidate_remedy(snapshot, &c, &linked, access);
        Shape::Advice { large, wide, remedy }
    };
    IndexRequest::Request(Request {
        access,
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

fn missing_index_finding(snapshot: &Snapshot, case: IndexRequest<'_>) -> Finding {
    let mut f = match case {
        IndexRequest::Literal(l) => literal_filter_finding(snapshot, l),
        IndexRequest::Request(r) => request_finding(snapshot, r),
    };
    f.facts.focuses_plan_view = true;
    f
}

/// Under a day: none of the window's statements asked for it, too soon to say they stopped.
fn lately_sentence(workload: Option<&Workload>, a: &LastAsked) -> String {
    t!(
        "check.missing_index.lately",
        window = a.window_possessive(workload),
        when = crate::queries::when_phrase(&a.last),
        silence = format::duration(a.silence * 1000.0)
    )
}

struct RequestWords<'a> {
    period: kit::CounterPeriod,
    workload: Option<&'a Workload>,
    taken_at: &'a str,
    writes_measured_per_day: bool,
}

impl RequestWords<'_> {
    fn writes(&self, total: f64, days: f64) -> String {
        self.period.how_many(total, days, culprit_core::key!("common.noun.write"), self.writes_measured_per_day)
    }
}

fn request_verdict(r: &Request<'_>) -> Verdict {
    Verdict {
        actionability: r.actionability.unwrap_or_default(),
        ..kit::verdict(Category::Indexes, r.severity, r.confidence)
    }
}

fn request_metrics(r: &Request<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if let Some(impact) = r.impact.as_ref().filter(|_| !matches!(r.shape, Shape::Previous)) {
        metrics.push(kit::metric(culprit_core::key!("common.metric.share_of_db_time"), impact.share, Unit::Ratio));
    }
    metrics.push(kit::metric(
        culprit_core::key!("check.missing_index.metric.lookups"),
        r.c.seeks + r.c.scans,
        Unit::Count,
    ));
    metrics.push(kit::metric(
        culprit_core::key!("check.missing_index.metric.improvement"),
        r.c.impact_pct / 100.0,
        Unit::Ratio,
    ));
    if let Some(rows) = r.rows {
        metrics.push(kit::metric(culprit_core::key!("common.metric.rows_in_table"), rows, Unit::Rows));
    }
    metrics
}

fn request_decision(r: &Request<'_>) -> Decision<()> {
    let table = format!("{}.{}", r.c.schema, r.c.table);
    let keys = r.c.keys();
    let mut d = kit::decision((), format!("{table}({})", keys.join(",")), SubjectKind::Table, table);
    d.facts.workload_dependency = Some(culprit_core::WorkloadDependency::CurrentStatements);
    d.facts.index_keys = keys;
    d.facts.focuses_plan_view = true;
    d.evidence.impact.score = ScoreBasis::Explicit(r.score);
    if let Some(impact) = r.impact.as_ref().filter(|_| !matches!(r.shape, Shape::Previous)) {
        d.evidence.impact.db_time_share = Some(impact.share);
        d.evidence.impact.time_ms_per_day = impact.per_day_ms;
    }
    d.facts.nothing_to_check = match r.shape {
        Shape::TooSmall(_) => Some(culprit_core::NothingToCheck::WhileSmall),
        Shape::Stopped { .. } => Some(culprit_core::NothingToCheck::UntilItReturns),
        _ => None,
    };
    d.evidence.inactive = r.inactive;
    d.evidence.last_seen = r.last_seen.as_deref().and_then(|at| culprit_model::UtcInstant::parse(at).ok());
    d.evidence.queries = query_refs(&r.linked);
    d.evidence.metrics = request_metrics(r);
    d
}

fn request_finding(snapshot: &Snapshot, r: Request<'_>) -> Finding {
    let native_fix = match &r.shape {
        Shape::Advice { remedy, .. } => Some(candidate_remedy_fix(snapshot, &r.c, &r.linked, remedy, r.access)),
        _ => None,
    };
    let write_days = match &r.shape {
        Shape::TooSmall(small) => small.writes.map(|(_, days)| days),
        Shape::Stopped { writes } => writes.map(|(_, days)| days),
        _ => None,
    };
    let context = RequestWords {
        period: kit::CounterPeriod::from_snapshot(snapshot, r.access),
        workload: snapshot.workload.as_ref(),
        taken_at: &snapshot.taken_at,
        writes_measured_per_day: write_days
            .is_some_and(|days| counters_measure_a_day_in(snapshot, days, r.access.profile())),
    };
    let mut finding =
        kit::legacy(&DECLARATION, request_decision(&r), request_verdict(&r), request_words(&r, &context, native_fix));
    // The existing upper wire projection preserves the original clock spelling.
    finding.last_seen = r.last_seen;
    finding
}

fn request_words(r: &Request<'_>, context: &RequestWords<'_>, native_fix: Option<CandidateFix>) -> Words {
    let c = &r.c;
    let linked = &r.linked;
    let keys = c.keys();
    let table_name = format!("{}.{}", c.schema, c.table);
    let key_text = format::list(&keys);
    let lookups = c.seeks + c.scans;
    let tense = if r.history { "past" } else { "present" };
    let mut f = Words { metric_labels: kit::metric_labels(&request_metrics(r)), ..Words::default() };
    f.title = t!("check.missing_index.title", table = &c.table, keys = &key_text, tense = tense);
    let mut summary = vec![
        t!(
            "check.missing_index.summary.asked",
            table = &table_name,
            keys = &key_text,
            lookups = format::count(lookups),
            since = context.period.say()
        ),
        t!(
            "check.missing_index.summary.reads_more",
            tense = tense,
            table = &table_name,
            counted = if r.rows.is_some() { "yes" } else { "no" },
            rows = r.rows.map(format::count).unwrap_or_default()
        ),
        t!("check.missing_index.summary.estimate", tense = tense, percent = format!("{:.0}", c.impact_pct)),
    ];
    match &r.impact {
        Some(impact) => {
            summary.push(t!(
                "check.missing_index.summary.share",
                n = linked.len().to_string(),
                tense = tense,
                share = format::percent(impact.share)
            ));
            f.impact_label = share_label(impact.share);
            f.impact_label_key = culprit_core::key!("support.impact.share").into();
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
            score = score.map(|s| format!("{s:.0}")).unwrap_or_default()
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
                when = crate::queries::when_phrase(&a.last),
                window = a.window(context.workload),
                lookups = format::count(lookups),
                since = context.period.say()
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
        Shape::Advice { large, wide, .. } => {
            if let Some(large) = large {
                f.caveats.push(large.note(&c.schema, &c.table));
            }
            if let Some(more) = wide {
                f.caveats.push(t!("check.missing_index.caveat.wide_include", count = more.to_string()));
            }
            let CandidateFix { fix, widens } = native_fix.expect("the legacy host supplies index advice");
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
