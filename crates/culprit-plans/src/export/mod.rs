//! Source-free plan/diff export rendering. The caller supplies the clock; renderers perform no I/O or analysis.
pub mod html;
pub mod markdown;
pub(crate) mod shares;
pub mod svg;
use crate::PlanDiff;
use crate::insights::PlanInput;
use crate::redact_plan;
pub use culprit_core::export::{ExportFile, ExportFormat, ExportNote, ExportOptions};
use culprit_core::redact::{redact_native, redact_sql};
use culprit_core::{Engine, Error, Plan, PlanKind, PlanNode, PlanPolicy, Result, engines::PlanView, t};
pub use html::{diff_html, plan_html};
pub use markdown::{diff_markdown, plan_markdown};
#[cfg(feature = "telemetry")]
pub use shares::{finding_no_share_reason, no_share_reason, shares_note};
pub use shares::{
    finding_no_share_reason_in, finding_no_share_reason_standalone, finding_no_share_reason_with, no_share_reason_in,
    no_share_reason_standalone, no_share_reason_with, shares_note_in, shares_note_standalone, shares_note_with,
    workload_finding_no_share_reason_in,
};
use std::borrow::Cow;

pub fn plan_native(plan: &Plan, options: &ExportOptions) -> Option<String> {
    plan_native_for(plan, options, None)
}

fn plan_native_for(plan: &Plan, options: &ExportOptions, policy: Option<PlanPolicy>) -> Option<String> {
    let raw = plan.raw.as_deref()?;
    Some(if options.redact {
        match policy {
            Some(policy) => culprit_core::redact::redact_native_in(raw, policy),
            None => redact_native(raw, plan.engine),
        }
    } else {
        raw.to_string()
    })
}

pub fn native_extension(plan: &Plan) -> &'static str {
    let raw = plan.raw.as_deref().unwrap_or("").trim_start();
    if raw.starts_with('<') {
        "sqlplan"
    } else if raw.starts_with('{') || raw.starts_with('[') {
        "json"
    } else {
        "txt"
    }
}

pub fn file_stem(title: &str) -> String {
    let mut out = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 60 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "culprit".into() } else { out }
}

pub fn prepared<'a>(plan: &'a Plan, options: &ExportOptions) -> Cow<'a, Plan> {
    prepared_for(plan, options, None)
}

fn prepared_for<'a>(plan: &'a Plan, options: &ExportOptions, policy: Option<PlanPolicy>) -> Cow<'a, Plan> {
    if options.redact {
        Cow::Owned(match policy {
            Some(policy) => crate::redact_plan_in(plan_with_policy(plan, policy)),
            None => redact_plan(plan),
        })
    } else {
        Cow::Borrowed(plan)
    }
}

pub fn sql_text(text: &str, engine: Engine, options: &ExportOptions) -> String {
    if options.redact { redact_sql(text.trim(), engine) } else { text.trim().to_string() }
}

pub fn plan_engine_label(plan: &Plan) -> &'static str {
    plan_engine_label_for(plan, None)
}

fn plan_engine_label_for(plan: &Plan, policy: Option<PlanPolicy>) -> &'static str {
    PlanInput::for_policy(plan, policy).label_for_saved_flavor()
}

pub fn kind_label(kind: PlanKind) -> String {
    match kind {
        PlanKind::Compiled => t!("common.plan_kind.compiled"),
        PlanKind::Estimated => t!("common.plan_kind.estimated"),
        PlanKind::Generic => t!("common.plan_kind.generic"),
        PlanKind::Actual => t!("common.plan_kind.actual"),
    }
}

pub fn kind_inline(kind: PlanKind) -> String {
    match kind {
        PlanKind::Compiled => t!("engine.export.plan_kind_inline.compiled"),
        PlanKind::Estimated => t!("engine.export.plan_kind_inline.estimated"),
        PlanKind::Generic => t!("engine.export.plan_kind_inline.generic"),
        PlanKind::Actual => t!("engine.export.plan_kind_inline.actual"),
    }
}

pub fn share(plan: &Plan, node: &PlanNode) -> Option<f64> {
    share_for(plan, node, None)
}

fn plan_with_policy(plan: &Plan, policy: PlanPolicy) -> PlanView<'_> {
    PlanView::open(plan, policy).expect("export preparation preserves plan identity")
}

fn shares_note_for(plan: &Plan, policy: Option<PlanPolicy>) -> Option<String> {
    match policy {
        Some(policy) => shares::shares_note_in(plan_with_policy(plan, policy), None),
        None => shares_note_standalone(plan),
    }
}

fn share_for(plan: &Plan, node: &PlanNode, policy: Option<PlanPolicy>) -> Option<f64> {
    PlanInput::for_policy(plan, policy).step_share(node)
}

fn clip_inline(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let mut cut: String = flat.chars().take(max).collect();
        cut.push('…');
        cut
    }
}

fn tree_node_label(node: &PlanNode) -> String {
    let mut label = node.op.clone();
    if let Some(object) = &node.object {
        label.push(' ');
        label.push_str(object);
    }
    if let Some(index) = &node.index {
        label.push_str(&format!(" ({index})"));
    }
    label
}

/// Render a [`Plan`] as a compact, indented plain-text operator tree (shared by MCP and portable tools).
pub fn format_plan_tree(plan: &Plan) -> String {
    format_plan_tree_for(plan, None)
}

pub fn format_plan_tree_in(view: PlanView<'_>) -> String {
    format_plan_tree_for(view.wire(), Some(view.policy()))
}

fn format_plan_tree_for(plan: &Plan, policy: Option<PlanPolicy>) -> String {
    let own_times = culprit_core::self_times(plan);
    let node_share = |node: &PlanNode| -> Option<f64> {
        if let Some(own) = &own_times {
            let total: f64 = own.values().sum();
            return (total > 0.0).then(|| own.get(&node.id).copied().unwrap_or(0.0) / total);
        }
        share_for(plan, node, policy)
    };
    fn visit(
        plan: &Plan,
        node: &PlanNode,
        depth: usize,
        node_share: &dyn Fn(&PlanNode) -> Option<f64>,
        out: &mut String,
    ) {
        let cost = node_share(node)
            .map(|s| format!("{:>4}", culprit_core::format::percent(s)))
            .unwrap_or_else(|| "   -".into());
        let mut line = format!("{cost}  {}{}", "  ".repeat(depth), tree_node_label(node));
        if plan.weighed() {
            line.push_str(&format!("  rows est {}", culprit_core::format::count(node.est_rows_total())));
        }
        if let Some(actual) = node.act_rows {
            line.push_str(&format!(" actual {}", culprit_core::format::count(actual)));
        }
        if let Some(read) = node.rows_read {
            line.push_str(&format!(" read {}", culprit_core::format::count(read)));
        }
        if let Some(seek) = &node.seek_predicate {
            line.push_str(&format!("  seek: {}", clip_inline(seek, 160)));
        }
        if let Some(filter) = &node.predicate {
            line.push_str(&format!("  filter: {}", clip_inline(filter, 160)));
        }
        if !node.warnings.is_empty() {
            let labels: Vec<String> = node.warnings.iter().map(|w| w.label()).collect();
            line.push_str(&format!("  ⚠ {}", labels.join(", ")));
        }
        out.push_str(&line);
        out.push('\n');
        for child in &node.children {
            visit(plan, child, depth + 1, node_share, out);
        }
    }
    let mut out = String::new();
    visit(plan, &plan.root, 0, &node_share, &mut out);
    if own_times.is_none()
        && let Some(note) = shares_note_for(plan, policy)
    {
        out.push_str(&format!("   -  {note}\n"));
    }
    out
}

pub fn rows_out(node: &PlanNode) -> Option<f64> {
    node.act_rows.or_else(|| (!node.facts().estimated_rows_unavailable).then(|| node.est_rows_total()))
}

pub fn estimated_cost(plan: &Plan) -> String {
    if plan.facts().estimated_cost_unavailable {
        t!("engine.export.unavailable")
    } else if plan.total_cost < 10.0 {
        format!("{:.3}", plan.total_cost)
    } else {
        culprit_core::format::count(plan.total_cost)
    }
}

pub fn table(node: &PlanNode) -> Option<String> {
    let object = node.object.as_deref()?;
    Some(object.rsplit('.').next().unwrap_or(object).chars().filter(|c| !matches!(c, '[' | ']' | '"' | '`')).collect())
}

pub fn where_(node: &PlanNode) -> String {
    match (table(node), node.index.as_deref()) {
        (Some(t), Some(i)) => format!("{t} · {i}"),
        (Some(t), None) => t,
        (None, _) => node.detail.clone().unwrap_or_default(),
    }
}

pub fn rows_text(node: &PlanNode) -> String {
    if node.facts().estimated_rows_unavailable {
        return node.act_rows.map_or_else(
            || t!("engine.export.unavailable"),
            |act| format!("{} → {}", t!("engine.export.unavailable"), culprit_core::format::count(act)),
        );
    }
    let est = node.est_rows_total();
    match node.act_rows {
        Some(act) => format!("{} → {}", culprit_core::format::count(est), culprit_core::format::count(act)),
        None => culprit_core::format::count(est),
    }
}

pub fn rows_phrase(node: &PlanNode) -> String {
    let Some(last) = rows_out(node) else { return t!("engine.export.row_count_unavailable") };
    t!("engine.export.rows_phrase", n = last.round(), rows = rows_text(node))
}

pub fn top_costs(plan: &Plan, limit: usize) -> Vec<(&'_ PlanNode, f64)> {
    top_costs_for(plan, limit, None)
}

fn top_costs_for(plan: &Plan, limit: usize, policy: Option<PlanPolicy>) -> Vec<(&PlanNode, f64)> {
    let mut list: Vec<(&PlanNode, f64)> =
        plan.nodes().into_iter().filter_map(|n| Some((n, share_for(plan, n, policy)?))).collect();
    list.sort_by(|a, b| b.1.total_cmp(&a.1));
    list.into_iter().filter(|(_, s)| *s >= 0.01).take(limit).collect()
}

pub fn node_label(node: &PlanNode) -> String {
    match table(node) {
        Some(table) => t!("engine.export.step_on", op = &node.op, table = table),
        None => node.op.clone(),
    }
}

/// A plan as Markdown, HTML or its native retained text. The explicit clock is presentation only.
pub fn export_plan(
    plan: &Plan,
    title: &str,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
) -> Result<ExportFile> {
    export_plan_for(plan, title, format, options, exported_at, None)
}

pub fn export_plan_in(
    plan: PlanView<'_>,
    title: &str,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
) -> Result<ExportFile> {
    export_plan_for(plan.wire(), title, format, options, exported_at, Some(plan.policy()))
}

fn share_title<'a>(title: &'a str, plan: &Plan, policy: Option<PlanPolicy>, redact: bool) -> Cow<'a, str> {
    if redact {
        let grammar = policy.map_or_else(|| plan.engine.grammar(), PlanPolicy::grammar);
        Cow::Owned(culprit_core::redact::redact_prose_for_grammar(title, grammar))
    } else {
        Cow::Borrowed(title)
    }
}

fn export_plan_for(
    plan: &Plan,
    title: &str,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    policy: Option<PlanPolicy>,
) -> Result<ExportFile> {
    let title = share_title(title, plan, policy, options.redact);
    let stem = if options.redact { "plan".into() } else { file_stem(&title) };
    Ok(match format {
        ExportFormat::Html => ExportFile {
            name: format!("{stem}.html"),
            contents: html::plan_html_for(plan, &title, options, exported_at, policy),
            format,
        },
        ExportFormat::Markdown => ExportFile {
            name: format!("{stem}.md"),
            contents: markdown::plan_markdown_for(plan, &title, options, exported_at, policy),
            format,
        },
        ExportFormat::Native => {
            let contents = plan_native_for(plan, options, policy).ok_or_else(|| {
                Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint"))
            })?;
            ExportFile { name: format!("{stem}.{}", native_extension(plan)), contents, format }
        }
    })
}

/// Borrowed identity of one comparison. This is neither serialized state nor native execution authority.
pub struct DiffExport<'a> {
    pub before: &'a Plan,
    pub after: &'a Plan,
    pub difference: &'a PlanDiff,
    pub before_name: &'a str,
    pub after_name: &'a str,
}

/// Render one supplied comparison with a caller-owned clock and redaction policy.
pub fn export_diff(
    comparison: &DiffExport<'_>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
) -> Result<ExportFile> {
    let before_name = share_title(comparison.before_name, comparison.before, None, options.redact);
    let after_name = share_title(comparison.after_name, comparison.after, None, options.redact);
    let comparison = DiffExport { before_name: &before_name, after_name: &after_name, ..*comparison };
    render_diff_file(&comparison, format, options, exported_at, None)
}

pub fn export_diff_in(
    (before, before_name): (PlanView<'_>, &str),
    (after, after_name): (PlanView<'_>, &str),
    catalogs: crate::CompareCatalogs<'_>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    roster: &culprit_core::Roster,
) -> Result<ExportFile> {
    let [before, after] = crate::admission::PlanRoster::new(roster, &[]).open_pair(before.wire(), after.wire())?;
    let catalogs = catalogs.for_pair(before, after)?;
    let before_name = share_title(before_name, before.wire(), Some(before.policy()), options.redact);
    let after_name = share_title(after_name, after.wire(), Some(after.policy()), options.redact);
    let difference = if options.redact {
        crate::compare::compare_redacted_in(before, &before_name, after, &after_name)
    } else {
        crate::compare::compare_in(before, &before_name, after, &after_name, catalogs)
    };
    let comparison = DiffExport {
        before: before.wire(),
        after: after.wire(),
        difference: &difference,
        before_name: &before_name,
        after_name: &after_name,
    };
    render_diff_file(&comparison, format, options, exported_at, Some([before.policy(), after.policy()]))
}

fn render_diff_file(
    comparison: &DiffExport<'_>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    policies: Option<[PlanPolicy; 2]>,
) -> Result<ExportFile> {
    let stem = if options.redact {
        "compare".into()
    } else {
        file_stem(&format!("compare {} {}", comparison.before_name, comparison.after_name))
    };
    Ok(match format {
        ExportFormat::Html => ExportFile {
            name: format!("{stem}.html"),
            contents: html::diff_html_for(comparison, options, exported_at, policies),
            format,
        },
        _ => ExportFile {
            name: format!("{stem}.md"),
            contents: markdown::diff_markdown_for(comparison, options, exported_at, policies),
            format: ExportFormat::Markdown,
        },
    })
}

#[cfg(test)]
mod tests;
