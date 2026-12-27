use culprit_checks::{blocking::code_note, case::words};
use culprit_core::analysis::plan_presentation::{PlanInput, redact_plan_in};
use culprit_core::{LiveState, ResolvedReport};
use culprit_model::disclosure::{SqlDisclosure, project_insights};
use culprit_model::reports::advice::{AdviceGap, CleanupKind, IndexAdvice};
use culprit_model::{
    Roster, Severity, format,
    interactive::ResultSet,
    plan::{DefinitionPayload, PlanNode},
    t,
};
use culprit_plans::view::{StepShare, hottest_step_in};
use culprit_protocol::{ActivityBlockingStatus, Session};
use culprit_workspace::presentation::{records, statement};
use serde_json::{Value, json};

use super::{BLUE, BOLD, DIM, Format, GREEN, Out, RED, YELLOW, bar, kb, plan_kind};
use std::fmt::Write as _;

/// The SQL of a session, and words for one that isn't what the session runs now: the last statement of an idle session,
/// or the whole batch of a request without a current statement. Without any SQL, the words say why.
pub(crate) fn session_work(session: &culprit_protocol::Session) -> (Option<String>, Option<&str>) {
    let missing = session.sql_unavailable.map(|reason| statement::why_missing(reason).render());
    if let Some(code) = &session.code {
        let text = match code.batch() {
            Some(DefinitionPayload::Available { text, .. }) => Some(text.as_str()),
            _ => session.sql.as_deref(),
        };
        let words = std::iter::once(code_note(code).render()).chain(missing).collect::<Vec<_>>();
        return (Some(words.join(" ")), text);
    }
    let words = session
        .sql_context
        .filter(|context| *context != culprit_protocol::SessionStatementContext::CurrentRequest)
        .map(|context| culprit_checks::blocking::statement_label(context).render());
    (words.or(missing), session.sql.as_deref())
}

pub(super) fn query_progress_json(
    progress: &culprit_core::QueryProgress,
    again: bool,
    roster: &Roster,
) -> culprit_model::error::Result<Value> {
    let projected = super::disclosure::query_progress(progress, roster)?;
    let mut value = records::progress(&projected)?;
    // The plan of one execution doesn't change, so `--watch` sends it once.
    value["plan"] = if again { Value::Null } else { json!(projected.plan) };
    Ok(value)
}

pub(super) fn index_advice_json(a: &IndexAdvice, report: &ResolvedReport<'_>) -> culprit_model::error::Result<Value> {
    let projected = super::disclosure::index_advice(a, report)?;
    culprit_model::present_json_for_owners(
        &projected,
        report.snapshot().roster(),
        culprit_model::AdviceDisclosure::Redacted,
    )
}

/// The rows of a step. An estimate is for the runs that happened, so an inner seek estimated right per run isn't shown as
/// off.
fn plan_rows(node: &PlanNode, weighed: bool) -> String {
    let estimated = if node.act_rows.is_some() { node.stated_rows_for_runs() } else { node.stated_rows_total() };
    match (estimated, node.act_rows) {
        (estimated, Some(actual)) => t!(
            "cli.plan.rows_actual",
            estimated = estimated.map_or_else(|| "—".into(), format::count),
            actual = format::count(actual)
        ),
        (Some(rows), None) if weighed => t!("cli.plan.rows", estimated = format::count(rows)),
        _ => String::new(),
    }
}

/// How much of the CPU time went into scalar functions, where the plan says that some did.
fn udf_cpu(summary: &culprit_model::plan::actual::ActualSummary) -> Option<String> {
    let ms = summary.udf_cpu_ms.filter(|ms| *ms > 0.0)?;
    Some(t!("cli.plan.udf_cpu", duration = format::duration(ms)))
}

impl Out {
    pub fn plan_in(&self, view: culprit_portable_roster::PlanView<'_>) -> culprit_model::error::Result<()> {
        let found = culprit_core::analysis::plan_presentation::insight_set_in(view)?;
        self.render_plan(view, found.insights(), |insight| found.stated_share(insight))
    }

    pub fn prepared_plan(&self, plan: &culprit_workspace::PreparedPlan) -> culprit_model::error::Result<()> {
        self.render_plan(plan.view(), plan.insights(), |insight| plan.stated_share(insight))
    }

    fn render_plan(
        &self,
        view: culprit_portable_roster::PlanView<'_>,
        source: &culprit_model::plan::PlanInsights,
        stated_share: impl Fn(&culprit_model::plan::PlanInsight) -> Option<f64>,
    ) -> culprit_model::error::Result<()> {
        let policy = SqlDisclosure::redacted(view.policy());
        if self.format == Format::Json {
            self.json(&records::plan(view, source, policy)?);
            return Ok(());
        }
        let summary = records::actual(view);
        let published = redact_plan_in(view)?;
        let view = culprit_portable_roster::PlanView::open(&published, view.policy())?;
        let mut found = source.clone();
        project_insights(&mut found, policy)?;
        // Shares are tied to the original prepared items by identity.
        let insights = self.plan_insights_text(&found, policy, |index| stated_share(&source.items[index]))?;
        let input = PlanInput::from_view(view);
        let plan = view.wire();
        let own = culprit_model::plan::actual::self_times(plan);
        match (&summary, &own) {
            (Some(s), Some(_)) => {
                let mut parts = vec![plan_kind(culprit_model::plan::PlanKind::Actual)];
                if let Some(ms) = s.elapsed_ms {
                    parts.push(t!("cli.plan.elapsed", duration = format::duration(ms)));
                }
                if let Some(ms) = s.cpu_ms {
                    parts.push(t!("cli.plan.cpu", duration = format::duration(ms)));
                }
                parts.extend(udf_cpu(s));
                if let Some(reads) = s.logical_reads {
                    parts.push(t!("cli.plan.reads", n = reads, count = format::count(reads)));
                }
                parts.push(t!("cli.plan.share_of_time"));
                self.line(self.paint(DIM, &parts.join(" · ")));
                if let (Some(granted), Some(used)) = (s.memory_granted_kb.filter(|g| *g > 0.0), s.memory_used_kb) {
                    self.line(format_args!(
                        "{}",
                        self.paint(DIM, &t!("cli.plan.memory", used = kb(used), granted = kb(granted)))
                    ));
                }
                if s.spilled {
                    self.line(self.paint(YELLOW, &format!("⚠ {}", t!("cli.plan.spilled"))));
                }
            }
            (Some(s), None) => {
                let line = std::iter::once(t!("cli.plan.last_run")).chain(udf_cpu(s)).collect::<Vec<_>>();
                self.line(self.paint(DIM, &line.join(" · ")));
            }
            _ if !plan.weighed() => {
                self.line(self.paint(DIM, &t!("cli.plan.access_path", kind = plan_kind(plan.kind))))
            }
            _ => {
                let facts = plan.facts();
                let cost = format::digits(format!("{:.2}", plan.total_cost));
                let line = if facts.virtual_indexes.is_empty() {
                    t!("cli.plan.total_cost", kind = plan_kind(plan.kind), cost = cost)
                } else {
                    t!(
                        "cli.plan.total_cost_virtual",
                        kind = plan_kind(plan.kind),
                        cost = cost,
                        indexes = facts.virtual_indexes.join(", ")
                    )
                };
                self.line(self.paint(DIM, &line));
            }
        }
        if let Some(s) = &summary {
            if let Some(at) = &s.last_run_at {
                self.line(self.paint(DIM, &t!("ui.actual_summary.last_run_at", at = at.replace('T', " "))));
            }
            if let Some(granted) = s.memory_granted_kb
                && s.memory_used_kb.is_none()
            {
                self.line(t!("cli.plan.memory_granted", granted = kb(granted)));
            }
            if !s.triggers.is_empty() {
                self.line(t!("cli.plan.triggers"));
                for trigger in &s.triggers {
                    let time = format::duration(trigger.time_ms);
                    let line = match trigger.calls {
                        Some(c) => t!("cli.plan.trigger_calls", time = time, n = c, count = format::count(c)),
                        None => time,
                    };
                    self.line(format_args!("  {}: {line}", trigger.name));
                }
            }
        }
        let total_time = own.as_ref().map(|t| t.values().sum::<f64>()).filter(|t| *t > 0.0);
        let flagged: Vec<u32> = found.items.iter().filter_map(|i| i.nodes.first().copied()).collect();
        self.plan_node(input, &plan.root, 0, own.as_ref().zip(total_time), &flagged);
        if let Some((node, StepShare::MeasuredTime { share, own_ms })) = hottest_step_in(input.portable()) {
            self.line(format_args!(
                "{}",
                self.paint(
                    DIM,
                    &t!(
                        "ui.actual_summary.slowest",
                        operator =
                            culprit_plans::export::node_label_for_grammar(node, input.portable().policy().grammar()),
                        time = format::duration(own_ms),
                        share = format::percent(share)
                    )
                )
            ));
        }
        // Shares of the estimated cost: why a step shows none ("—").
        if total_time.is_none()
            && let Some(note) = culprit_plans::export::shares_note_in(input.portable(), None)
        {
            self.line(self.paint(DIM, &format!("   —  {note}")));
        }
        self.text(format_args!("{insights}"));
        Ok(())
    }

    /// Insights under the tree: what's wrong, how to fix it, how to check, most important first.
    fn plan_insights_text(
        &self,
        found: &culprit_model::plan::PlanInsights,
        policy: SqlDisclosure,
        stated_share: impl Fn(usize) -> Option<f64>,
    ) -> culprit_model::error::Result<String> {
        let mut text = String::from("\n");
        if found.items.is_empty() {
            let _ = writeln!(text, "{}", self.paint(BOLD, &t!("cli.plan.no_problems")));
        } else {
            let _ =
                writeln!(text, "{}", self.paint(BOLD, &t!("cli.plan.insights", count = found.items.len().to_string())));
        }
        for (index, i) in found.items.iter().enumerate() {
            let badge = match i.severity {
                Severity::High => self.paint(RED, &format!("{:<6}", t!("cli.severity.high"))),
                Severity::Medium => self.paint(YELLOW, &format!("{:<6}", t!("cli.severity.medium"))),
                Severity::Low => self.paint(DIM, &format!("{:<6}", t!("cli.severity.low"))),
            };
            // What a rule says about the whole plan names no operator.
            let operator = match i.nodes.first() {
                Some(id) => format!(" · {}", t!("cli.plan.operator", id = id.to_string())),
                None => String::new(),
            };
            // A share of the work only where the plan states one (`insights::stated_share`): not a rule's own weight,
            // nor on a plan without costs, a cheap plan or a step whose cost rests on a guess.
            let share = match stated_share(index) {
                Some(share) => format!("{} · ", t!("cli.plan.share_of_work", share = format::percent(share))),
                None => String::new(),
            };
            let _ = writeln!(
                text,
                "\n{badge}  {}  {}",
                self.paint(BOLD, &i.title),
                self.paint(DIM, &format!("· {share}{}{operator}", i.rule.as_str()))
            );
            let _ = writeln!(text, "        {}", i.detail);
            let _ = writeln!(text, "        {} {}", self.paint(BOLD, &t!("cli.fix")), i.fix);
            if let Some(sql) = &i.fix_sql {
                for line in policy.present_advice(sql)?.lines() {
                    let _ = writeln!(text, "            {}", self.paint(DIM, line));
                }
            }
            let _ = writeln!(text, "        {} {}", self.paint(BOLD, &t!("cli.verify")), i.verify);
        }
        if let Some(note) = &found.note {
            let _ = writeln!(text, "\n{}", self.paint(DIM, note));
        }
        Ok(text)
    }

    #[cfg(test)]
    pub(crate) fn prepared_insight_output(
        &self,
        plan: &culprit_workspace::PreparedPlan,
    ) -> culprit_model::error::Result<(Value, String)> {
        let policy = SqlDisclosure::redacted(plan.view().policy());
        Ok((
            records::plan(plan.view(), plan.insights(), policy)?,
            self.plan_insights_text(plan.insights(), policy, |index| plan.stated_share(&plan.insights().items[index]))?,
        ))
    }

    fn plan_node(
        &self,
        input: PlanInput<'_>,
        node: &PlanNode,
        depth: usize,
        time: Option<(&std::collections::HashMap<u32, f64>, f64)>,
        flagged: &[u32],
    ) {
        // An operator the engine doesn't time (SQL Server's Compute Scalar) has no time of its own to state.
        let own_ms = time.filter(|_| node.act_time_ms.is_some()).and_then(|(t, _)| t.get(&node.id).copied());
        // The share of the measured time, else of the estimated cost where the plan can state one (none beside a step it
        // puts no cost on, nor on rows that rest on a default guess).
        let pct = match time {
            Some((_, total)) => own_ms.map(|ms| ms / total),
            None => input.step_share(node),
        };
        // A plan without costs or times (SQLite) has no shares or estimates to print.
        let weighed = time.is_some() || input.wire().weighed();
        let rows = plan_rows(node, weighed);
        let label = format!(
            "{}{}{}{}",
            if flagged.contains(&node.id) { "◆ " } else { "" },
            node.op,
            node.object.as_deref().map(|o| format!(" {o}")).unwrap_or_default(),
            node.index.as_deref().map(|i| format!(" ({i})")).unwrap_or_default()
        );
        let pct_text = match pct {
            Some(p) if weighed => format!("{:>4}", format::percent(p)),
            None if weighed => "   —".to_string(),
            _ => "   ·".to_string(),
        };
        let pct_text = if weighed && pct.is_some_and(|p| p >= 0.3) { self.paint(RED, &pct_text) } else { pct_text };
        let warnings: Vec<String> = node.warnings.iter().map(|w| w.label()).collect();
        let timing =
            own_ms.filter(|ms| *ms >= 0.5).map(|ms| format!(" · {}", format::duration(ms))).unwrap_or_default();
        self.line(format_args!(
            "{pct_text}  {}{}  {}{}",
            "  ".repeat(depth),
            label,
            self.paint(DIM, &format!("{rows}{timing}")),
            if warnings.is_empty() {
                String::new()
            } else {
                self.paint(YELLOW, &format!("  ⚠ {}", warnings.join(", ")))
            }
        ));
        for child in &node.children {
            self.plan_node(input, child, depth + 1, time, flagged);
        }
    }

    /// A running statement. With `again`, a refresh under `--watch` (text mode reprints compactly).
    pub fn query_progress(
        &self,
        progress: &culprit_core::QueryProgress,
        again: bool,
        roster: &Roster,
    ) -> culprit_model::Result<()> {
        if self.format == Format::Json {
            self.json(&query_progress_json(progress, again, roster)?);
        } else {
            roster.admit_value(progress)?;
            self.progress_text(progress);
        }
        Ok(())
    }

    fn progress_text(&self, progress: &culprit_core::QueryProgress) {
        if progress.running != Some(true) {
            let message = if progress.running == Some(false) {
                t!("cli.progress.idle", session = &progress.session)
            } else {
                t!("cli.progress.unavailable", session = &progress.session)
            };
            self.line(self.paint(DIM, &message));
            if let Some(note) = &progress.note {
                self.line(self.paint(DIM, note));
            }
            return;
        }
        let mut head = vec![t!("cli.progress.session", session = &progress.session)];
        if let Some(ms) = progress.elapsed_ms {
            head.push(t!("cli.progress.running", duration = format::duration(ms)));
        }
        if let Some(ms) = progress.cpu_ms {
            head.push(t!("cli.progress.cpu", duration = format::duration(ms)));
        }
        if let Some(reads) = progress.logical_reads {
            head.push(t!("cli.plan.reads", n = reads, count = format::count(reads)));
        }
        if let Some(rows) = progress.rows_examined {
            head.push(t!("cli.progress.rows_examined", n = rows, count = format::count(rows)));
        }
        if let Some(wait) = &progress.wait {
            head.push(t!("cli.progress.waiting_on", wait = wait));
        }
        self.line(self.paint(BOLD, &head.join(" · ")));
        if let Some(phase) = &progress.phase {
            let pct = progress.phase_fraction.map(|p| format!(" · {}", format::percent(p))).unwrap_or_default();
            self.line(format_args!("{phase}{pct}"));
        }
        if let Some(estimate) = &progress.estimate {
            let pct = estimate.fraction();
            self.line(format_args!(
                "{} {}  {}",
                bar(pct, 24),
                format::percent(pct),
                self.paint(DIM, &estimate.basis())
            ));
        }
        if let Some(report) = &progress.current_work_report {
            self.line(format_args!("{}", culprit_workspace::presentation::native::current_request_work(report)));
        }
        let Some(plan) = &progress.plan else {
            if let Some(note) = &progress.note {
                self.line(self.paint(DIM, note));
            }
            return;
        };
        let by_id: std::collections::HashMap<u32, &culprit_model::actual::NodeProgress> =
            progress.nodes.iter().map(|n| (n.node_id, n)).collect();
        if let Some(hot) = progress.hot_node.and_then(|id| plan.nodes().into_iter().find(|n| n.id == id)) {
            let label = format!("{}{}", hot.op, hot.object.as_deref().map(|o| format!(" {o}")).unwrap_or_default());
            self.line(self.paint(YELLOW, &t!("cli.progress.busiest", step = label)));
        }
        fn visit(
            out: &Out,
            node: &PlanNode,
            depth: usize,
            by_id: &std::collections::HashMap<u32, &culprit_model::actual::NodeProgress>,
        ) {
            let label = format!("{}{}", node.op, node.object.as_deref().map(|o| format!(" {o}")).unwrap_or_default());
            let line = match by_id.get(&node.id) {
                Some(p) => {
                    let state = match p.state {
                        culprit_model::actual::NodeState::Pending => out.paint(DIM, &t!("cli.progress.state.waiting")),
                        culprit_model::actual::NodeState::Running => {
                            out.paint(GREEN, &t!("cli.progress.state.running"))
                        }
                        culprit_model::actual::NodeState::Done => out.paint(DIM, &t!("cli.progress.state.done")),
                    };
                    let over = if let Some(ratio) = p.over_estimate {
                        let factor = t!("common.factor", n = format::count(ratio));
                        out.paint(YELLOW, &format!(" {}", t!("cli.progress.over_estimate", factor = factor)))
                    } else {
                        String::new()
                    };
                    let rows = match (p.rows, p.est_rows) {
                        (Some(rows), Some(estimate)) => t!(
                            "cli.progress.rows",
                            n = estimate,
                            done = format::count(rows),
                            estimated = format::count(estimate)
                        ),
                        (Some(rows), None) => format::count(rows),
                        (None, Some(estimate)) => {
                            t!("cli.progress.rows_estimated", n = estimate, count = format::count(estimate))
                        }
                        (None, None) => String::new(),
                    };
                    format!(
                        "{} {:>4}  {}{}  {rows}{}  {}",
                        bar(p.fraction.unwrap_or(0.0), 10),
                        p.fraction.map_or_else(|| "—".to_owned(), format::percent),
                        "  ".repeat(depth),
                        label,
                        over,
                        state
                    )
                }
                None => format!(
                    "{}  {}{}  {}",
                    " ".repeat(16),
                    "  ".repeat(depth),
                    label,
                    node.stated_rows_total()
                        .map(|rows| t!("cli.progress.rows_estimated", n = rows, count = format::count(rows)))
                        .unwrap_or_default()
                ),
            };
            out.line(line);
            for child in &node.children {
                visit(out, child, depth + 1, by_id);
            }
        }
        visit(self, &plan.root, 0, &by_id);
        if let Some(note) = &progress.note {
            self.line(self.paint(DIM, note));
        }
    }

    pub fn live(&self, live: &LiveState) {
        if self.format == Format::Json {
            return self.json(&json!(live));
        }
        let waiting = live.waiting();
        if waiting == 0 {
            if live.blocking_incomplete() {
                self.line(t!("cli.live.no_blocker"));
            } else {
                self.line(t!("cli.live.no_blocking"));
            }
        } else {
            self.line(format_args!(
                "{} {}",
                self.paint(RED, "!"),
                t!("cli.live.blocked", n = waiting, count = waiting.to_string())
            ));
        }
        for shortage in &live.finished.shortages {
            self.line(format_args!("{} {}", self.paint(RED, "!"), shortage.headline));
            for said in words::in_short(&shortage.case) {
                self.line(format_args!("  {}", said.render()));
            }
            for note in &shortage.notes {
                self.line(format_args!("  {note}"));
            }
        }
        for note in live.all_notes() {
            self.line(t!("cli.live.limitation", note = note));
        }
        if let Some(census) = &live.session_census {
            self.line(format_args!("{}", census.summary));
        }
        let excerpt =
            |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(80).collect::<String>();
        let blocked_by = |session: &Session| {
            let blocker = session.blocked_by.as_deref()?;
            Some(match session.blocking_status {
                Some(ActivityBlockingStatus::OnlyCandidate) => t!("cli.live.blocked_by_likely", session = blocker),
                _ => t!("cli.live.blocked_by", session = blocker),
            })
        };
        for s in &live.sessions {
            let (words, sql) = session_work(s);
            let work = words.into_iter().chain(sql.map(excerpt)).collect::<Vec<_>>().join(" · ");
            self.line(format_args!(
                "{:>6}  {:<10} {:>9}  {}{}  {work}",
                s.id,
                s.state,
                s.elapsed_ms.map(format::duration).unwrap_or_default(),
                s.wait.as_deref().unwrap_or(""),
                blocked_by(s).map(|said| format!(" {said}")).unwrap_or_default(),
            ));
        }
    }

    pub fn result_set(&self, rs: &ResultSet) {
        if self.format == Format::Json {
            return self.json(&json!(rs));
        }
        self.line(format_args!("{}", rs.columns.join("\t")));
        for row in &rs.rows {
            let cells: Vec<String> = row
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    Value::Null => "NULL".into(),
                    other => other.to_string(),
                })
                .collect();
            self.line(format_args!("{}", cells.join("\t")));
        }
        let tail = if rs.columns.is_empty() {
            rs.messages.join(" ")
        } else {
            let n = rs.rows.len();
            if rs.truncated {
                t!("cli.result.rows_truncated", n = n, count = n.to_string())
            } else {
                t!("cli.result.rows", n = n, count = n.to_string())
            }
        };
        self.line(self.paint(DIM, &format!("{tail} · {}", format::duration(rs.elapsed_ms))));
    }

    pub fn catalog(&self, catalog: &culprit_workspace::catalog::Catalog) {
        if self.format == Format::Json {
            return self.json(&json!(catalog));
        }
        for t in &catalog.tables {
            let cols: Vec<String> = t.columns.iter().map(|c| format!("{} {}", c.name, c.data_type)).collect();
            self.line(format_args!(
                "{}.{}{}  {}",
                t.schema,
                self.paint(BOLD, &t.name),
                if t.view { format!(" {}", t!("cli.catalog.view")) } else { String::new() },
                self.paint(DIM, &cols.join(", "))
            ));
        }
        if !catalog.databases.is_empty() {
            self.line(self.paint(DIM, &t!("cli.catalog.databases", databases = catalog.databases.join(", "))));
        }
    }

    pub fn saved_queries(&self, queries: &[culprit_workspace::saved::SavedQuery]) {
        if self.format == Format::Json {
            return self.json(&json!({ "queries": queries }));
        }
        if queries.is_empty() {
            self.line(format_args!("{} {}", t!("cli.saved.none"), t!("cli.saved.save_one")));
        }
        for q in queries {
            let first = q.sql.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            let target = q.connection.as_deref().map(|c| format!("  ·  {c}")).unwrap_or_default();
            self.line(format_args!("{}{}", self.paint(BOLD, &q.name), self.paint(DIM, &target)));
            let first: String = first.chars().take(100).collect();
            self.line(format_args!("  {}", self.paint(DIM, &first)));
        }
    }

    pub fn saved_query(&self, query: &culprit_workspace::saved::SavedQuery) {
        if self.format == Format::Json {
            return self.json(&json!(query));
        }
        self.line(self.paint(BOLD, &query.name));
        if let Some(description) = &query.description {
            self.line(self.paint(DIM, description));
        }
        self.line(format_args!("{}", query.sql.trim()));
    }

    pub fn index_advice(&self, report: &ResolvedReport<'_>) -> culprit_model::error::Result<()> {
        let advice = culprit_workspace::index_advice_in(report);
        if self.format == Format::Json {
            self.json(&index_advice_json(&advice, report)?);
            return Ok(());
        }
        let a = &super::disclosure::index_advice(&advice, report)?;
        let policy = SqlDisclosure::redacted(report.snapshot().engine());
        let indent =
            |text: &str, prefix: &str| text.lines().map(|l| format!("{prefix}{l}")).collect::<Vec<_>>().join("\n");
        self.line(format_args!(
            "{}  {}",
            self.paint(BOLD, &t!("cli.indexes.title", connection = &a.connection)),
            self.paint(
                DIM,
                &if a.counters.is_empty() {
                    t!("cli.indexes.no_counters")
                } else {
                    t!("cli.indexes.counted", counters = &a.counters)
                },
            )
        ));
        if a.candidates.is_empty() && a.cleanups.is_empty() && a.tables.is_empty() && !a.definitions_unread() {
            let nothing =
                if a.unjudged.is_empty() { t!("cli.indexes.nothing") } else { t!("cli.indexes.nothing_unjudged") };
            self.line(format_args!("\n{nothing}"));
        }
        for unjudged in a.unjudged.iter().filter(|unjudged| unjudged.gap != AdviceGap::Definitions) {
            self.line(self.paint(DIM, &unjudged.why));
        }
        if !a.candidates.is_empty() {
            self.line(format_args!(
                "\n{}",
                self.paint(BOLD, &t!("cli.indexes.add", count = a.candidates.len().to_string()))
            ));
            for (n, c) in a.candidates.iter().enumerate() {
                let weight = match (c.db_time_share, c.queries.len()) {
                    (Some(share), q) if q > 0 => {
                        t!("cli.indexes.share_queries", share = format::percent(share), n = q, count = q.to_string())
                    }
                    (_, q) if q > 0 => t!("cli.indexes.queries", n = q, count = q.to_string()),
                    _ => String::new(),
                };
                let (table, keys) = (format!("{}.{}", c.schema, c.table), c.keys.join(", "));
                let index = if c.include.is_empty() {
                    t!("cli.indexes.index", table = table, keys = keys)
                } else {
                    t!("cli.indexes.index_include", table = table, keys = keys, columns = c.include.join(", "))
                };
                self.line(format_args!("  {:>2}  {}  {}", n + 1, self.paint(BOLD, &index), self.paint(DIM, &weight)));
                self.line(format_args!("{}", indent(&c.reason, "      ")));
                if let Some(w) = &c.widens {
                    self.line(self.paint(DIM, &format!("      {}", t!("cli.indexes.widens", index = w))));
                }
                if c.requests.len() > 1 {
                    let n = c.requests.len();
                    let merges = t!("cli.indexes.merges", n = n, count = n.to_string());
                    self.line(self.paint(DIM, &format!("      {merges}")));
                }
                if let Some(sql) = &c.sql {
                    self.line(self.paint(BLUE, &indent(&policy.present_suggested(sql)?, "      ")));
                }
                if let Some(cost) = &c.write_cost {
                    self.line(self.paint(DIM, &format!("      {cost}")));
                }
            }
        }
        if !a.cleanups.is_empty() {
            self.line(format_args!(
                "\n{}",
                self.paint(BOLD, &t!("cli.indexes.clean_up", count = a.cleanups.len().to_string()))
            ));
            for c in &a.cleanups {
                let kind = match c.kind {
                    CleanupKind::Duplicate => t!("cli.indexes.kind.duplicate"),
                    CleanupKind::Prefix => t!("cli.indexes.kind.covered"),
                    CleanupKind::Overlap => t!("cli.indexes.kind.overlaps"),
                    CleanupKind::Unused => t!("cli.indexes.kind.unused"),
                };
                self.line(format_args!(
                    "  {}  {}  {}",
                    self.paint(YELLOW, &format!("{kind:<9}")),
                    self.paint(BOLD, &format!("{}.{}.{}", c.schema, c.table, c.index)),
                    self.paint(DIM, &c.size_bytes.map(format::bytes).unwrap_or_default())
                ));
                self.line(format_args!("{}", indent(&c.reason, "             ")));
                for caveat in &c.caveats {
                    self.line(self.paint(DIM, &indent(caveat, "             ")));
                }
                if let Some(sql) = &c.sql {
                    self.line(self.paint(BLUE, &indent(&policy.present_suggested(sql)?, "             ")));
                }
            }
        }
        if !a.tables.is_empty() {
            self.line(format_args!(
                "\n{}",
                self.paint(BOLD, &t!("cli.indexes.tables", count = a.tables.len().to_string()))
            ));
            for t in &a.tables {
                self.line(format_args!("  {}  {}", self.paint(BOLD, &format!("{}.{}", t.schema, t.table)), t.reason));
            }
        }
        if !a.rewrites.is_empty() {
            // Projected with the rest of the advice: each statement is a bounded one-line preview.
            self.line(format_args!("\n{}", self.paint(DIM, &t!("view.advisor.note.rewrites"))));
            for query in &a.rewrites {
                self.line(format_args!("  {}", query.text));
            }
        }
        for note in &a.notes {
            self.line(format_args!("\n{}", self.paint(DIM, note)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::{InsightArea, InsightDraft, PlanInsights, PlanRuleId, SqlIdent};

    #[test]
    fn advice_on_the_whole_plan_names_no_operator() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = culprit_workspace::plan_io::read(r#"{"Plan":{"Node Type":"Result","Total Cost":1.0}}"#, &roster);
        let plan = source.unwrap().portable().clone();
        let owner = roster.require(&plan.engine).unwrap().plan_policy();
        let advice = |nodes| {
            let rule = PlanRuleId::from_static("no-parallelism");
            let item = InsightDraft::new(rule, InsightArea::Parallelism, 0.5, nodes).finish(&plan, &owner);
            let found = PlanInsights { items: vec![item], ..Default::default() };
            Out::plain(Format::Text, None).plan_insights_text(&found, SqlDisclosure::redacted(owner), |_| None).unwrap()
        };
        assert!(advice(vec![7]).contains("· no-parallelism · operator 7"), "{}", advice(vec![7]));
        assert!(!advice(vec![]).contains("operator"), "{}", advice(vec![]));
    }

    #[test]
    fn a_step_without_an_estimate_isnt_printed_as_no_rows() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = culprit_workspace::plan_io::read(r#"{"Plan":{"Node Type":"Result","Total Cost":1.0}}"#, &roster);
        let mut plan = source.unwrap().portable().clone();
        let mut printed = |estimate, actual| {
            plan.root.set_stated_rows(estimate);
            plan.root.act_rows = actual;
            plan_rows(&plan.root, true)
        };
        assert_eq!(printed(Some(0.0), Some(7.0)), "rows 0 → 7");
        assert_eq!(printed(None, Some(7.0)), "rows — → 7");
        assert_eq!(printed(Some(5.0), None), "rows 5");
        assert_eq!(printed(None, None), "");
    }

    #[test]
    fn cli_plan_json_keeps_names_and_presents_typed_sql() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = culprit_workspace::plan_io::read(
            r#"{"Plan":{"Node Type":"Seq Scan","Schema":"shop","Relation Name":"orders","Total Cost":12.5}}"#,
            &roster,
        )
        .unwrap();
        let mut plan = source.portable().clone();
        let owner = roster.require(&plan.engine).unwrap().plan_policy();
        let policy = SqlDisclosure::redacted(owner);
        plan.root.names.relation = Some(culprit_model::PlanRelationName {
            catalog: Some(SqlIdent::new("sales").unwrap()),
            schema: Some(SqlIdent::new("shop").unwrap()),
            relation: SqlIdent::new("orders").unwrap(),
        });
        plan.root.names.alias = Some(SqlIdent::new("\u{202e}CANARY_ALIAS").unwrap());
        plan.root.object = Some("sales.shop.orders".into());
        plan.root.index = Some("ix;CANARY_INDEX".into());
        let mut item =
            InsightDraft::new(PlanRuleId::from_static("missing-index"), InsightArea::Index, 0.5, vec![plan.root.id]);
        item.fix_sql = owner.index_advice(&["sales", "shop", "orders"], &["customer_id".into()], &[], None);
        let found = PlanInsights { items: vec![item.finish(&plan, &owner)], ..Default::default() };
        let wire = culprit_portable_roster::BuiltinPlan::new(plan).unwrap();
        let view = culprit_portable_roster::PlanView::open(&wire, owner).unwrap();
        let value = records::plan(view, &found, policy).unwrap();
        assert!(!value.to_string().contains("CANARY") && !value.to_string().contains('\u{202e}'), "{value}");
        assert_eq!(value["root"]["object"], "sales.shop.orders");
        assert!(value["root"]["index"].is_null());
        let sql = value["insights"]["items"][0]["fix_sql"].as_str().unwrap();
        assert!(sql.contains("sales.shop.orders (customer_id)"), "{sql}");
    }
}
