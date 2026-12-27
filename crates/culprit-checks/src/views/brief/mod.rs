//! Portable agent brief renderer over findings, snapshots, and engine-supplied brief rules.

use std::fmt::Write;

use culprit_check_kit::workload_finding::total_wait;
use culprit_model::catalog::ForeignKey;
use culprit_model::finding::{BriefRules, Finding, QueryRef};
use culprit_model::plan::{NodeKind, PlanNode};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Engine, Environment, Metric, Profile, Unit, format, t};
use culprit_plans::insights::PlanInput;
use culprit_protocol::derived_diagnosis::DerivedCase;

use crate::heavy_query::IdleKind;
use crate::refine::PortableFacts;

mod codebase;
pub mod plan_share;

pub use codebase::{FixSql, gone_after_rescan, word_codebase_for_finding};
pub use plan_share::{finding_step_share, finding_step_with};

pub type NoShareReason<'a, Query> = dyn Fn(PlanInput<'a>, &'a Query, &'a PlanNode) -> Option<String> + 'a;

/// Borrowed inputs needed to render one agent brief without binding to Core's concrete report type.
pub struct BriefInput<'a, P, C, V, W> {
    pub connection: &'a str,
    pub product: &'a str,
    pub database: &'a str,
    pub environment: Environment,
    pub taken_at: &'a str,
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub foreign_keys: &'a [ForeignKey],
    pub table_target: &'a dyn Fn(&str, &str) -> culprit_check_kit::statement_handle::TableTarget,
    pub profile: &'a Profile,
    pub owner: Option<Engine>,
    pub owner_rules: &'a BriefRules,
    pub all_rules: &'a [&'a BriefRules],
    pub plan_for_query: &'a dyn Fn(&'a QueryStat<P, C, V, W>) -> Option<PlanInput<'a>>,
    pub no_share_reason: &'a NoShareReason<'a, QueryStat<P, C, V, W>>,
    pub idle_kind: &'a dyn Fn(&'a QueryStat<P, C, V, W>) -> Option<IdleKind>,
    /// `None` in a report from before findings had one.
    pub case: Option<&'a DerivedCase>,
}

/// Render the markdown brief for one finding.
pub fn render_agent_brief<'a, P, C, V, W, Facts: PortableFacts>(
    input: &BriefInput<'a, P, C, V, W>,
    finding: &Finding<Facts>,
    disclosure: culprit_model::AdviceDisclosure,
) -> culprit_model::Result<String> {
    let fix_sql = finding
        .fix
        .as_ref()
        .and_then(|fix| fix.sql.as_ref())
        .map(|sql| culprit_model::present_suggested(sql, disclosure, input.profile.dialect(), input.profile.grammar()))
        .transpose()?;
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", finding.title);
    let _ = writeln!(
        out,
        "{}\n",
        t!(
            "view.brief.header.database",
            connection = input.connection,
            product = input.product,
            database = input.database,
            environment = format!("{:?}", input.environment).to_lowercase(),
            id = finding.id.as_str(),
            actionability = finding.actionability.label(),
            severity = format!("{:?}", finding.severity).to_lowercase(),
            confidence = format!("{:?}", finding.confidence).to_lowercase(),
            taken_at = input.taken_at
        )
    );
    let _ = writeln!(out, "{}\n\n{}\n", t!("view.brief.section.whats_happening"), finding.summary);

    if !finding.metrics.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.evidence"));
        for m in &finding.metrics {
            let _ = writeln!(out, "- {}: {}", m.label, metric_text(m, input.all_rules));
        }
        let _ = writeln!(out);
    }

    let who = input.case.map(crate::case::words::in_short).unwrap_or_default();
    if !who.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.who"));
        for sentence in who {
            let _ = writeln!(out, "- {}", sentence.render());
        }
        let _ = writeln!(out);
    }

    let queries: Vec<_> =
        finding.queries.iter().filter_map(|r| input.workload?.query(&r.id).map(|q| (r, q))).take(5).collect();
    if !queries.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.queries"));
        for (r, q) in queries {
            // What it costs as every list of statements says it (`Workload::cost_of`): over Culprit's scans where they
            // measured it, with the totals beside where those differ twofold; when it ran as well as how often, a
            // burst on its day and a rate a day only where its runs came that way.
            let Some(workload) = input.workload else { continue };
            let cost = workload.cost_of(q);
            let period_note = cost
                .activity
                .as_ref()
                .map(|_| {
                    let basis = cost.over.clone().unwrap_or_else(|| workload.window_phrase());
                    t!("view.brief.query.period_note", basis = basis)
                })
                .unwrap_or_default();
            // One run or two far apart: what they took, never an average that hides it (`QueryStat::few_runs`).
            let took = q.few_runs_took().map_or_else(
                || t!("view.brief.query.average", duration = format::duration(cost.mean_ms)),
                |took| t!("view.brief.query.which_took", took = took),
            );
            let _ = writeln!(
                out,
                "Query `{}`{} — {} of database time, {}, {took}{period_note}{}{}:\n",
                q.id,
                q.object_name.as_deref().map(|o| format!(" in `{o}`")).unwrap_or_default(),
                format::percent(cost.share),
                cost.runs,
                cost.totals.map(|t| format!(" ({t})")).unwrap_or_default(),
                // A statement that stopped running: these are what it ran before, not what it runs now.
                if finding.inactive { t!("view.brief.query.no_longer_runs") } else { String::new() }
            );
            if let Some(site) = culprit_model::sql::extract_call_site(&q.text) {
                let _ = writeln!(out, "{}\n", t!("view.brief.query.call_site", site = site));
            }
            let _ = writeln!(out, "```sql\n{}\n```\n", q.text.trim());
            if let Some(plan) = (input.plan_for_query)(q)
                && let Some(step) = PlanStep::select(finding, r, q, plan, input.no_share_reason)
            {
                plan_line(&mut out, step);
            }
        }
    }

    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "{}\n\n{}\n", t!("view.brief.section.fix"), fix.summary);
        if let Some(sql) = &fix_sql {
            let _ = writeln!(out, "```sql\n{sql}\n```\n");
        }
        if let Some(cost) = &fix.cost {
            let _ = writeln!(out, "{}\n", t!("view.brief.fix.cost", cost = cost));
        }
    }
    if !finding.verify.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.verify"));
        // A finding names no connection (it is shared and exported); the brief is read where Culprit runs, so its
        // commands name this one.
        let command = crate::indexes::wording::WHAT_CHANGED_COMMAND;
        let named = command.replace("<connection>", input.connection);
        for v in &finding.verify {
            let _ = writeln!(out, "- {}", v.replace(command, &named));
        }
        let _ = writeln!(out);
    }
    if !finding.caveats.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.caveats"));
        for c in &finding.caveats {
            let _ = writeln!(out, "- {}", c.replace('\n', "\n  "));
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "{}\n\n{}",
        t!("view.brief.section.codebase"),
        codebase::codebase(input, finding, fix_sql.as_deref())
    );
    Ok(out)
}

/// The share of database time a finding's statement is said to take, on every surface that lists its statements (the
/// brief, the exports): the one its findings are weighed by (`Workload::statement_share`), over Culprit's scans where
/// they measured it, otherwise its time weighed by how long its plan was cached (`share_of`).
pub fn query_share<P, C, V, W, Facts>(
    workload: &Workload<P, C, V, W>,
    _finding: &Finding<Facts>,
    q: &QueryStat<P, C, V, W>,
) -> f64 {
    workload.statement_share(q)
}

/// "Plan: the most expensive step (64% of estimated cost) is `Seq Scan` on `public.orders` …": the step the reader looks
/// at, with its share only where the plan can state one, and why there is none where it can't.
struct PlanStep<'a> {
    input: PlanInput<'a>,
    node: &'a PlanNode,
    no_share_reason: Option<String>,
}

impl<'a> PlanStep<'a> {
    fn select<P, C, V, W, Facts: PortableFacts>(
        finding: &Finding<Facts>,
        reference: &QueryRef,
        query: &'a QueryStat<P, C, V, W>,
        input: PlanInput<'a>,
        no_share_reason: &NoShareReason<'a, QueryStat<P, C, V, W>>,
    ) -> Option<Self> {
        let node = plan_share::finding_step_with(finding, reference, input)?;
        let no_share_reason =
            if input.wire().weighed() && finding.facts.portable().uncosted_plan_explained != Some(true) {
                no_share_reason(input, query, node)
            } else {
                None
            };
        Some(Self { input, node, no_share_reason })
    }
}

fn plan_line(out: &mut String, step: PlanStep<'_>) {
    let PlanStep { input, node, no_share_reason } = step;
    let plan = input.wire();
    let on = node.object.as_deref().map(|o| format!(" on `{o}`")).unwrap_or_default();
    if !plan.weighed() {
        // A plan without costs: the step the finding names, with no share it doesn't have, and what the step
        // does, which is its point.
        let _ = writeln!(
            out,
            "{}\n",
            t!(
                "view.brief.plan.unweighed",
                op = &node.op,
                on = &on,
                detail = node.detail.as_deref().map(|d| format!(": `{}`", d.replace('`', ""))).unwrap_or_default()
            )
        );
        return;
    }
    let share = input.step_share(node);
    // "The most expensive" only for the plan's costliest step, and only where the plan can state its share. An exchange
    // (Gather Merge) is never it, so where one is costed higher the step is the costliest that works on the data.
    let exchange_costs_more =
        plan.nodes().iter().any(|n| n.kind == NodeKind::Parallelism && n.self_cost > node.self_cost);
    let what = match (share, plan.hottest()) {
        (Some(_), Some(h)) if h.id == node.id && exchange_costs_more => t!("view.brief.plan.most_expensive_data"),
        (Some(_), Some(h)) if h.id == node.id => t!("view.brief.plan.most_expensive"),
        _ => t!("view.brief.plan.about"),
    };
    let _ = write!(
        out,
        "{}",
        t!(
            "view.brief.plan.weighed",
            what = &what,
            share = share.map(|s| t!("view.brief.plan.share", share = format::percent(s))).unwrap_or_default(),
            op = &node.op,
            on = &on,
            predicate =
                node.predicate.as_deref().map(|p| format!(" filtering `{}`", format::predicate(p))).unwrap_or_default()
        )
    );
    if let Some(why) = no_share_reason {
        let why = if input.uncosted_steps().is_empty() { why } else { t!("view.brief.plan.uncosted") };
        let _ = write!(out, " {why}");
    }
    let _ = writeln!(out, "\n");
}

/// A finding's metric as its *Evidence* line says it, on every surface that lists one (the brief, the exports).
///
/// Metrics declared in any supplied engine's `total_wait_metrics` are rendered to the second under an hour so they
/// agree with the wait-total wording in their findings' titles and summaries.
pub fn metric_text(m: &Metric, rules: &[&BriefRules]) -> String {
    let is_total_wait = rules.iter().any(|r| r.total_wait_metrics.contains(&m.key.as_str()));
    match m.unit {
        Unit::Ms if is_total_wait => total_wait(m.value),
        Unit::Ms => format::duration(m.value),
        Unit::Bytes => format::bytes(m.value),
        Unit::Ratio => format::percent(m.value),
        // "Counting for: 9.5 days" as the summary says it, never rounded up past what was counted.
        Unit::Days => format::days(m.value),
        Unit::Text => m.text.clone().unwrap_or_default(),
        Unit::Count | Unit::Rows | Unit::Pages => format::count(m.value),
    }
}

#[cfg(test)]
mod tests;
