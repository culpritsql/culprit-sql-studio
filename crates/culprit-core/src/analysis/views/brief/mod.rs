use std::fmt::Write;

use crate::{
    CheckEngines, CheckPlans, Finding, NodeKind, Plan, PlanNode, QueryStat, Report, ResolvedReport, ResolvedSnapshot,
    SnapshotDraft as Snapshot, Workload,
};
use culprit_model::finding::{Category, QueryRef, SubjectKind};
use culprit_model::{Metric, Profile, Unit, format, t};

use crate::analysis::queries::IdleKind;
use crate::analysis::support::{check_query_plan, first_verb, main_statement, names_table, write_targets_with};

mod codebase;
mod plan_share;

pub use codebase::gone_after_rescan;
pub use plan_share::{finding_step_in, finding_step_share_in};

use codebase::codebase;

pub fn agent_brief_in(report: &ResolvedReport<'_>, finding: &Finding) -> crate::Result<String> {
    let snapshot = report.snapshot();
    let owner = snapshot.engine();
    let plans = CheckEngines::Admitted(snapshot.roster()).plans();
    brief_with_profile(report.wire(), finding, owner.spec(), Some(plans), Some(*snapshot))
}

fn brief_with_profile(
    report: &Report,
    finding: &Finding,
    profile: &Profile,
    plans: Option<CheckPlans<'_>>,
    snapshot: Option<ResolvedSnapshot<'_>>,
) -> crate::Result<String> {
    let s = &report.snapshot;
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", finding.title);
    let _ = writeln!(
        out,
        "{}\n",
        t!(
            "view.brief.header.database",
            connection = &s.connection,
            product = &s.server.product,
            database = &s.server.database,
            environment = format!("{:?}", s.environment).to_lowercase(),
            id = finding.id.as_str(),
            actionability = finding.actionability.label(),
            severity = format!("{:?}", finding.severity).to_lowercase(),
            confidence = format!("{:?}", finding.confidence).to_lowercase(),
            taken_at = s.taken_at.as_str()
        )
    );
    let _ = writeln!(out, "{}\n\n{}\n", t!("view.brief.section.whats_happening"), finding.summary);

    if !finding.metrics.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.evidence"));
        for m in &finding.metrics {
            let _ = writeln!(out, "- {}: {}", m.label, metric_text(m));
        }
        let _ = writeln!(out);
    }

    let queries: Vec<_> =
        finding.queries.iter().filter_map(|r| s.workload.as_ref()?.query(&r.id).map(|q| (r, q))).take(5).collect();
    if !queries.is_empty() {
        let _ = writeln!(out, "{}\n", t!("view.brief.section.queries"));
        for (r, q) in queries {
            // What it costs as every list of statements says it (`Workload::cost_of`): over Culprit's scans where they
            // measured it, with the totals beside where those differ twofold; when it ran as well as how often, a
            // burst on its day and a rate a day only where its runs came that way.
            let Some(workload) = s.workload.as_ref() else { continue };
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
                "Query `{}`{} — {} of DB time, {}, {took}{period_note}{}{}:\n",
                q.id,
                q.object_name.as_deref().map(|o| format!(" in `{o}`")).unwrap_or_default(),
                format::percent(cost.share),
                cost.runs,
                cost.totals.map(|t| format!(" ({t})")).unwrap_or_default(),
                // A statement that stopped running: these are what it ran before, not what it runs now.
                if finding.inactive { t!("view.brief.query.no_longer_runs") } else { String::new() }
            );
            if let Some(site) = crate::sql::extract_call_site(&q.text) {
                let _ = writeln!(out, "{}\n", t!("view.brief.query.call_site", site = site));
            }
            let _ = writeln!(out, "```sql\n{}\n```\n", q.text.trim());
            if let Some(input) = crate::analysis::support::check_query_plan(q, plans)
                && let Some(step) = PlanStep::select(finding, r, q, input, snapshot)
            {
                plan_line(&mut out, step);
            }
        }
    }

    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "{}\n\n{}\n", t!("view.brief.section.fix"), fix.summary);
        if let Some(sql) = &fix.sql {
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
        let command = crate::analysis::queries::WHAT_CHANGED_COMMAND;
        let named = command.replace("<connection>", &s.connection);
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
        codebase(report, finding, profile, plans, snapshot.map(|snapshot| snapshot.engine()))
    );
    Ok(out)
}

/// The share of database time a finding's statement is said to take, on every surface that lists its statements (the
/// brief, the exports): the one its findings are weighed by ([`Workload::statement_share`]), over Culprit's scans where
/// they measured it, otherwise its time weighed by how long its plan was cached (`share_of`).
pub fn query_share(workload: &Workload, _finding: &Finding, q: &QueryStat) -> f64 {
    workload.statement_share(q)
}

/// "Plan: the most expensive step (64% of estimated cost) is `Seq Scan` on `public.orders` …": the step the reader looks
/// at, with its share only where the plan can state one, and why there is none where it can't.
struct PlanStep<'a> {
    input: crate::analysis::plan_presentation::PlanInput<'a>,
    node: &'a PlanNode,
    no_share_reason: Option<String>,
}

impl<'a> PlanStep<'a> {
    fn select(
        finding: &Finding,
        reference: &QueryRef,
        query: &QueryStat,
        input: crate::analysis::plan_presentation::PlanInput<'a>,
        snapshot: Option<ResolvedSnapshot<'_>>,
    ) -> Option<Self> {
        let node = plan_share::finding_step_with(finding, reference, input)?;
        let no_share_reason = if input.wire().weighed() && finding.facts.uncosted_plan_explained != Some(true) {
            let view = input.admitted_view();
            let runs =
                snapshot.and_then(|snapshot| crate::analysis::plan_runs::WorkloadPlan::open(view, snapshot, query));
            culprit_plans::export::finding_no_share_reason_in(
                input.portable(),
                node,
                runs.as_ref().map(crate::analysis::plan_runs::WorkloadPlan::context),
            )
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
        // A plan without costs (SQLite): the step the finding names, with no share it doesn't have, and what the step
        // does, which is its point ("USING AUTOMATIC COVERING INDEX").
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

/// Metrics that total a wait, by key: said to the second under an hour (`signals::total_wait`), the way their findings'
/// titles and summaries say them ("2 min 32 s", where a rounded "3 min" would disagree with the title above it).
pub const TOTAL_WAIT_METRICS: &[&str] = &[
    crate::key!("check.last_page_insert.metric.time"),
    crate::key!("check.lock_escalations.metric.time_waiting"),
    crate::key!("check.row_lock_waits.metric.time"),
];

/// A finding's metric as its *Evidence* line says it, on every surface that lists one (the brief, the exports).
pub fn metric_text(m: &Metric) -> String {
    match m.unit {
        Unit::Ms if TOTAL_WAIT_METRICS.contains(&m.key.as_str()) => crate::analysis::signals::total_wait(m.value),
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
mod tests {
    use super::{
        Category, CheckEngines, CheckPlans, Finding, IdleKind, Metric, NodeKind, PlanNode, PlanStep, Profile, QueryRef,
        QueryStat, Report, ResolvedReport, ResolvedSnapshot, Snapshot, SubjectKind, TOTAL_WAIT_METRICS, Unit, Workload,
        Write, agent_brief_in, brief_with_profile, check_query_plan, codebase, finding_step_in, finding_step_share_in,
        first_verb, format, gone_after_rescan, main_statement, metric_text, names_table, plan_line, plan_share, t,
        write_targets_with,
    };

    #[test]
    fn a_postgres_brief_matches_the_saved_transcript() {
        let wire: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let finding = &wire.findings[0];
        assert_eq!(finding.id, "big-result:9065391607317686058");
        // The parent transcript records the saved reader's brief. Remove the transcript's
        // four-space indent and its separator before the next finding.
        let transcript = include_str!("../../../../../../fixtures/golden/pg-demo.report.txt");
        let (_, finding_text) = transcript.split_once("=== finding big-result:9065391607317686058\n").unwrap();
        let (_, brief) = finding_text.split_once("\nbrief:\n").unwrap();
        let (brief, _) = brief.split_once("\n\n=== finding ").unwrap();
        let expected =
            brief.lines().map(|line| line.strip_prefix("    ").unwrap_or(line)).collect::<Vec<_>>().join("\n") + "\n";
        for roster in [
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap(),
            culprit_portable_roster::builtin_roster(),
        ] {
            let report = ResolvedReport::resolve(&wire, &roster).unwrap();
            assert_eq!(agent_brief_in(&report, finding).unwrap(), expected);
        }
    }

    #[test]
    fn a_brief_renders_a_foreign_plan_only_under_a_roster_admitting_its_owner() {
        use culprit_model::EngineRefusal;

        let mut wire: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let mysql: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
        let mut plan = mysql.queries().iter().find_map(|query| query.plan.clone()).unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.op = "Fixture foreign plan step".into());
        let query = &mut wire.snapshot.workload.as_mut().unwrap().queries[0];
        let mut finding = wire.findings[0].clone();
        finding.queries = vec![QueryRef { id: query.id.clone(), plan_node: Some(plan.root.id), note: None }];
        query.plan = Some(plan);

        let both =
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES, crate::engine_ids::MYSQL]).unwrap();
        let report = ResolvedReport::resolve(&wire, &both).unwrap();
        let brief = agent_brief_in(&report, &finding).unwrap();
        assert!(brief.contains("`Fixture foreign plan step`"));

        let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &excluded).err(),
            Some(EngineRefusal::UnknownEngine { tag: "mysql".into() })
        );
        let wrong = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &wrong).err(),
            Some(EngineRefusal::UnknownEngine { tag: "postgres".into() })
        );
    }

    // A metric that totals a wait is said to the second by what it is, whatever language its label is in.
    #[test]
    fn a_total_wait_is_said_to_the_second_in_another_language() {
        crate::i18n::scope("fr", || {
            let waited = Metric::said(crate::key!("check.row_lock_waits.metric.time"), 152_000.0, Unit::Ms);
            assert_ne!(waited.label, "Time waiting since start");
            assert_eq!(metric_text(&waited), crate::analysis::signals::total_wait(152_000.0));
            assert_ne!(metric_text(&waited), format::duration(152_000.0));
        });
    }
}
