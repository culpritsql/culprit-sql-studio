//! Markdown plan/diff rendering and escaped text primitives with an explicit caller-owned footer time.
use super::{ExportOptions, estimated_cost, kind_inline, node_label_for_grammar, rows_text, where_for_grammar};
use crate::ChangeKind;
use culprit_model::plan::{PlanNode, PortablePlan as Plan};
use culprit_model::{format, t};
use std::collections::HashMap;
use std::fmt::Write;

const MAX_STEPS: usize = 40;
const NBSP: char = '\u{a0}';

/// A table cell: kept on one line, with HTML, Markdown and pipes escaped.
pub fn cell(raw: &str) -> String {
    text(raw)
}

/// Database-sourced text (names, titles built from them) outside code: HTML and Markdown that would render in a pull
/// request or wiki become plain characters. A table named `<img src=x onerror=…>` stays text.
pub fn text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            // Characters Markdown would turn into links, images, emphasis or headings inside a line.
            '[' | ']' | '*' | '_' | '`' | '|' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Inline code that survives backticks in the text.
pub fn code(text: &str) -> String {
    let mut max_run = 0usize;
    let mut run = 0usize;
    for byte in text.bytes() {
        if byte == b'`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if max_run > 0
        || text.starts_with('`')
        || text.ends_with('`')
        || (text.starts_with(' ') && text.ends_with(' ') && text.bytes().any(|b| b != b' '))
    {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}

pub fn fence(out: &mut String, lang: &str, text: &str) {
    let ticks = if text.contains("```") { "````" } else { "```" };
    let _ = writeln!(out, "{ticks}{lang}\n{}\n{ticks}\n", text.trim_end());
}

pub fn redaction_note(out: &mut String, options: &ExportOptions) {
    if options.redact {
        let _ = writeln!(out, "> {}\n", t!("engine.export.redacted"));
    }
}

/// When it was exported, and the finding it is when it is one.
pub fn footer(out: &mut String, finding: Option<&str>, exported_at: &str) {
    let footer = match finding {
        Some(id) => t!("engine.export.md.footer_finding", when = text(exported_at), id = code(id)),
        None => t!("engine.export.md.footer", when = text(exported_at)),
    };
    let _ = writeln!(out, "<sub>{footer}</sub>");
}

/// The table's column of rows: estimated, or estimated and actual when the plan ran.
pub fn rows_column(plan: &Plan) -> String {
    if plan.kind == culprit_model::plan::PlanKind::Actual {
        t!("engine.export.column.rows_actual")
    } else {
        t!("engine.export.column.rows_estimated")
    }
}

/// One plan: where the cost goes, the operators as an indented table, warnings, notes and the statement.
pub fn plan_markdown_in(
    view: crate::insights::PlanInput<'_>,
    title: &str,
    options: &ExportOptions,
    exported_at: &str,
) -> String {
    let policy = view.policy();
    let title = super::share_title(title, policy, options.redact);
    let prepared = view.presentation(options.redact);
    let view = prepared.input();
    let plan = view.wire();
    let mut out = String::new();
    let count = plan.nodes().len();
    let _ = writeln!(out, "## {}\n", text(title.trim()));
    let line = t!(
        "engine.export.plan_line",
        engine = super::plan_engine_label_in(view),
        kind = kind_inline(plan.kind),
        n = count,
        count = format::digits(count.to_string()),
        cost = estimated_cost(plan)
    );
    let _ = writeln!(out, "{line}\n");
    redaction_note(&mut out, options);
    plan_body_for(&mut out, view, Some(options));
    footer(&mut out, None, exported_at);
    out
}

fn plan_body_for(out: &mut String, view: crate::insights::PlanInput<'_>, notes: Option<&ExportOptions>) {
    let grammar = view.grammar();
    let plan = view.wire();
    let shares = super::shares::PlanShares::new(view);
    let costs: Vec<String> = shares
        .top_costs(4)
        .iter()
        .map(|(n, s)| format!("**{}** {}", format::percent(*s), cell(&node_label_for_grammar(n, grammar))))
        .collect();
    if !costs.is_empty() {
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.where_cost_goes"), costs.join(" · "));
    }
    let hot = plan.hottest().map(|n| n.id);
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} |",
        t!("engine.export.column.step"),
        t!("engine.export.column.table_index"),
        t!("engine.export.column.cost"),
        rows_column(plan),
        t!("engine.export.column.notes")
    );
    let _ = writeln!(out, "|---|---|---:|---:|---|");
    let mut rows = Vec::new();
    walk(&plan.root, 0, &mut rows);
    for (node, depth) in rows.iter().take(MAX_STEPS) {
        let indent: String = std::iter::repeat_n(NBSP, depth * 3).collect();
        let arrow = if *depth > 0 { "↳ " } else { "" };
        // No share where the plan can't state one (no costs, a step it doesn't cost, a default guess).
        let stated = shares.share(node);
        let mut notes_cell: Vec<String> = node.warnings.iter().map(|w| w.label().to_string()).collect();
        if Some(node.id) == hot && stated.is_some_and(|s| s >= 0.05) {
            notes_cell.insert(0, t!("engine.export.most_expensive"));
        }
        // An exchange's cost is the charge for passing rows between threads: never the step where the work is.
        if node.kind == culprit_model::plan::NodeKind::Parallelism && stated.is_some_and(|s| s >= 0.05) {
            notes_cell.insert(0, t!("engine.export.passing_rows"));
        }
        let _ = writeln!(
            out,
            "| {indent}{arrow}{} | {} | {} | {} | {} |",
            cell(&node.op),
            cell(&where_for_grammar(node, grammar)),
            stated.map(format::percent).unwrap_or_else(|| "—".into()),
            rows_text(node),
            cell(&notes_cell.join(", "))
        );
    }
    if rows.len() > MAX_STEPS {
        let more = rows.len() - MAX_STEPS;
        let _ = writeln!(
            out,
            "\n_{}_",
            t!("engine.export.md.more_operators", n = more, count = format::digits(more.to_string()))
        );
    }
    let _ = writeln!(out);
    if let Some(note) = shares.note(None) {
        let _ = writeln!(out, "_{}_\n", text(&note.replace('`', "")));
    }
    let predicates: Vec<String> = rows
        .iter()
        .filter(|(n, _)| shares.share(n).is_some_and(|s| s >= 0.05))
        .flat_map(|(n, _)| {
            let mut lines = Vec::new();
            if let Some(p) = &n.seek_predicate {
                let line = t!(
                    "engine.export.seeks_on",
                    step = cell(&node_label_for_grammar(n, grammar)),
                    predicate = code(&format::predicate(p))
                );
                lines.push(format!("- {line}"));
            }
            if let Some(p) = &n.predicate {
                let line = t!(
                    "engine.export.filters",
                    step = cell(&node_label_for_grammar(n, grammar)),
                    predicate = code(&format::predicate(p))
                );
                lines.push(format!("- {line}"));
            }
            lines
        })
        .collect();
    if !predicates.is_empty() {
        let _ = writeln!(out, "**{}**\n\n{}\n", t!("engine.export.predicates_heading"), predicates.join("\n"));
    }
    if !plan.warnings.is_empty() {
        let names: Vec<String> = plan.warnings.iter().map(|w| w.label()).collect();
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.plan_warnings"), names.join(", "));
    }
    if !plan.index_hints.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.index_hints_heading"));
        for h in &plan.index_hints {
            let Some(name) = &h.target else { continue };
            let keys: Vec<_> = h
                .equality
                .iter()
                .chain(h.inequality.iter())
                .map(|key| text(&culprit_model::plan::format_plan_ident_for_grammar(key.as_str(), grammar)))
                .collect();
            let table = code(&crate::insights::relation_label_for_grammar(name, grammar));
            let (keys, percent) = (keys.join(", "), format::percent(h.impact_pct / 100.0));
            let hint = if h.include.is_empty() {
                t!("engine.export.index_hint", table = table, keys = keys, percent = percent)
            } else {
                let columns = h
                    .include
                    .iter()
                    .map(|column| text(&culprit_model::plan::format_plan_ident_for_grammar(column.as_str(), grammar)))
                    .collect::<Vec<_>>()
                    .join(", ");
                t!("engine.export.index_hint_include", table = table, keys = keys, columns = columns, percent = percent)
            };
            let _ = writeln!(out, "- {hint}");
        }
        let _ = writeln!(out);
    }
    if let Some(options) = notes {
        notes_section_for(out, options, plan, grammar);
    }
    if let Some(statement) = &plan.statement {
        let _ = writeln!(out, "<details><summary>{}</summary>\n", t!("engine.export.statement"));
        fence(out, "sql", statement);
        let _ = writeln!(out, "</details>\n");
    }
}

pub fn notes_section_for(
    out: &mut String,
    options: &ExportOptions,
    plan: &Plan,
    grammar: &culprit_model::GrammarProfile,
) {
    if options.notes.is_empty() {
        return;
    }
    let mut by_id = HashMap::new();
    for node in plan.nodes() {
        by_id.entry(node.id).or_insert(node);
    }
    let _ = writeln!(out, "**{}**\n", t!("engine.export.insights"));
    for n in super::share_notes(options, grammar).iter() {
        let on = n
            .node
            .and_then(|id| by_id.get(&id).copied())
            .map(|x| format!(" ({})", cell(&node_label_for_grammar(x, grammar))))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "- **{}**{on}{}",
            cell(&n.title),
            n.detail.as_deref().map(|d| format!(" — {}", text(d))).unwrap_or_default()
        );
        if let Some(fix) = &n.fix {
            let _ = writeln!(out, "  {}", t!("engine.export.note_fix", fix = text(fix)));
        }
    }
    let _ = writeln!(out);
}

fn walk<'a>(node: &'a PlanNode, depth: usize, out: &mut Vec<(&'a PlanNode, usize)>) {
    out.push((node, depth));
    for c in &node.children {
        walk(c, depth + 1, out);
    }
}

/// Two plans compared: the lead sentence, the numbers side by side, what changed, why the optimizer may have chosen
/// differently, and each plan's steps.
pub(crate) fn diff_markdown_for(
    comparison: &super::DiffExport<'_>,
    options: &ExportOptions,
    exported_at: &str,
) -> String {
    let super::DiffExport { before: a, after: b, difference: diff, before_name: name_a, after_name: name_b } =
        *comparison;
    let before = a.presentation(options.redact);
    let after = b.presentation(options.redact);
    let (a, b) = (before.input(), after.input());
    let mut out = String::new();
    let _ = writeln!(out, "## {}\n", t!("engine.export.plan_comparison", a = text(name_a), b = text(name_b)));
    redaction_note(&mut out, options);
    if let Some((lead, rest)) = diff.headlines.split_first() {
        let _ = writeln!(out, "**{}**\n", text(lead));
        for h in rest {
            let _ = writeln!(out, "- {}", text(h));
        }
        if !rest.is_empty() {
            let _ = writeln!(out);
        }
    }
    let _ = writeln!(out, "| | {} | {} |\n|---|---:|---:|", cell(name_a), cell(name_b));
    let row = |label: String, a: String, b: String| format!("| {label} | {a} | {b} |");
    let _ = writeln!(
        out,
        "{}",
        row(
            t!("engine.export.row.engine"),
            super::plan_engine_label_in(a).into(),
            super::plan_engine_label_in(b).into()
        )
    );
    let _ = writeln!(out, "{}", row(t!("engine.export.plan"), kind_inline(a.wire().kind), kind_inline(b.wire().kind)));
    let _ = writeln!(
        out,
        "{}",
        row(t!("engine.export.row.estimated_cost"), estimated_cost(a.wire()), estimated_cost(b.wire()))
    );
    if let (Some(ta), Some(tb)) = (diff.time_a_ms, diff.time_b_ms) {
        let _ =
            writeln!(out, "{}", row(t!("engine.export.row.actual_time"), format::duration(ta), format::duration(tb)));
    }
    let operators =
        row(t!("engine.export.row.operators"), a.wire().nodes().len().to_string(), b.wire().nodes().len().to_string());
    let _ = writeln!(out, "{operators}\n");
    if !diff.changes.is_empty() {
        let _ = writeln!(out, "### {}\n", t!("engine.export.what_changed"));
        for c in diff.changes.iter().take(20) {
            let detail = c.detail.as_deref().map(|d| format!(" — {d}")).unwrap_or_default();
            let _ = writeln!(out, "- **{}** {}{}", change_word(c.kind), text(&c.title), text(&detail));
        }
        let _ = writeln!(out);
    }
    if !diff.scenarios.is_empty() {
        let _ = writeln!(out, "### {}\n", t!("engine.export.why_differently"));
        for s in &diff.scenarios {
            let detail = s.detail.as_deref().map(|d| format!(" {d}")).unwrap_or_default();
            let _ = writeln!(out, "- **{}**{}", text(&s.title), text(&detail));
        }
        let _ = writeln!(out);
    }
    for (name, view) in [(name_a, a), (name_b, b)] {
        let count = view.wire().nodes().len();
        let summary = t!(
            "engine.export.md.plan_operators",
            name = text(name),
            n = count,
            count = format::digits(count.to_string())
        );
        let _ = writeln!(out, "<details><summary>{summary}</summary>\n");
        plan_body_for(&mut out, view, None);
        let _ = writeln!(out, "</details>\n");
    }
    notes_section_for(&mut out, options, b.wire(), b.grammar());
    footer(&mut out, None, exported_at);
    out
}

/// What kind of change a comparison found: "Access", "Cost".
pub fn change_word(kind: ChangeKind) -> String {
    match kind {
        ChangeKind::Access => t!("engine.export.change.access"),
        ChangeKind::Operator => t!("engine.export.change.operator"),
        ChangeKind::Added => t!("engine.export.change.added"),
        ChangeKind::Removed => t!("engine.export.change.removed"),
        ChangeKind::Cost => t!("engine.export.change.cost"),
        ChangeKind::Rows => t!("engine.export.change.rows"),
        ChangeKind::Warning => t!("engine.export.change.warning"),
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::plan::{
        ExportOptions, NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan,
    };

    use super::{cell, code, diff_markdown_for, text};

    #[test]
    fn database_text_stays_text() {
        assert_eq!(text("T <img src=x onerror=alert(1)>"), "T &lt;img src=x onerror=alert(1)&gt;");
        assert_eq!(text("[click](https://example.com)"), "\\[click\\](https://example.com)");
        assert_eq!(text("order_items is *hot*"), "order\\_items is \\*hot\\*");
        assert_eq!(cell("a | b\nc"), "a \\| b c");
        assert_eq!(code("orders"), "`orders`");
        assert_eq!(code("`orders`"), "`` `orders` ``");
        assert_eq!(code("`a``b`"), "``` `a``b` ```");
    }

    fn plan() -> PortablePlan {
        PortablePlan {
            engine: crate::redact::test_plan_policy().id().clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 0,
                names: PlanNodeNames::default(),
                op: "Seq Scan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: Default::default(),
                facts: PlanNodeFacts::default(),
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: Default::default(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        }
    }

    #[test]
    fn a_step_without_an_estimate_isnt_said_to_return_no_rows() {
        let mut plan = plan();
        let tree = |plan: &PortablePlan| {
            crate::export::format_plan_tree_in(
                crate::insights::PlanInput::for_policy(plan, crate::redact::test_plan_policy()).unwrap(),
            )
        };
        assert!(tree(&plan).contains("rows est 1"), "{}", tree(&plan));
        plan.root.set_stated_rows(None);
        assert!(!tree(&plan).contains("rows est"), "{}", tree(&plan));
    }

    #[test]
    fn compare_headlines_escape_only_names_not_structural_markdown() {
        let policy = crate::redact::test_plan_policy();
        let a = plan();
        let b = plan();
        let diff = crate::PlanDiff {
            headlines: vec![
                "Plan 69 scans _hyper_1_14_chunk where Plan 68 seeks ix_customers_email.".into(),
                r#"Plan 69 scans "a*`[b]<c|d\e" where Plan 68 seeks ix_1."#.into(),
            ],
            cost_a: Some(1.0),
            cost_b: Some(1.0),
            cost_ratio: Some(1.0),
            time_a_ms: None,
            time_b_ms: None,
            verdict: None,
            comparable: true,
            same_shape: true,
            changes: vec![],
            matches: vec![],
            only_a: vec![],
            only_b: vec![],
            warnings_added: vec![],
            warnings_removed: vec![],
            regions: vec![],
            scenarios: vec![],
        };
        let comparison = super::super::DiffExport {
            before: crate::insights::PlanInput::for_policy(&a, policy).unwrap(),
            after: crate::insights::PlanInput::for_policy(&b, policy).unwrap(),
            difference: &diff,
            before_name: "Plan 68",
            after_name: "Plan 69",
        };
        let md = diff_markdown_for(&comparison, &ExportOptions { redact: true, notes: vec![] }, "2026-12-07T00:00:00Z");
        let lines: Vec<&str> = md.lines().collect();
        assert!(
            lines.contains(&"**Plan 69 scans \\_hyper\\_1\\_14\\_chunk where Plan 68 seeks ix\\_customers\\_email.**"),
            "headline underscores must be escaped while structural bold stays intact:\n{md}"
        );
        assert!(
            lines.contains(&r#"- Plan 69 scans "a\*\`\[b\]&lt;c\|d\\e" where Plan 68 seeks ix\_1."#),
            "headline hostile characters must be escaped while structural list marker stays intact:\n{md}"
        );
        assert!(
            lines.contains(&"| | Plan 68 | Plan 69 |") && lines.contains(&"|---|---:|---:|"),
            "structural markdown table pipes must not be escaped:\n{md}"
        );
    }
}
