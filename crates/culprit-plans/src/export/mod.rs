//! Source-free plan/diff export rendering. The caller supplies the clock; renderers perform no I/O or analysis.
pub mod html;
pub mod markdown;
pub mod shares;
pub mod svg;
use crate::PlanDiff;
use crate::insights::PlanInput;
use crate::{NamedPlan, PlanScope, PlanSource, Selected};
pub use culprit_model::plan::{ExportFile, ExportFormat, ExportNote, ExportOptions};
use culprit_model::plan::{NativePlanFacts, PlanKind, PlanNode, PlanWire, PortablePlan as Plan};
use culprit_model::{EngineId, EngineOwners, Error, PlanPolicy, Result, t};
pub use html::plan_html_in;
pub use markdown::plan_markdown_in;
pub use shares::{finding_no_share_reason_in, no_share_reason_in, shares_note_in, workload_finding_no_share_reason_in};
use std::borrow::Cow;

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

pub fn prepared_in<'a>(view: PlanInput<'a>, options: &ExportOptions) -> Cow<'a, Plan> {
    if options.redact { Cow::Owned(crate::redact::portable(view)) } else { Cow::Borrowed(view.wire()) }
}

fn prepared_for<'a>(plan: &'a Plan, options: &ExportOptions, policy: PlanPolicy) -> Cow<'a, Plan> {
    prepared_in(plan_with_policy(plan, policy), options)
}

pub fn sql_text_for_grammar(
    text: &str,
    grammar: &culprit_model::dialect::GrammarProfile,
    options: &ExportOptions,
) -> String {
    let text = text.trim();
    if options.redact { culprit_model::sql::redact_sql_for_grammar(text, grammar) } else { text.to_string() }
}

pub fn plan_engine_label_in(view: PlanInput<'_>) -> &'static str {
    view.policy().label_for_saved_flavor(view.wire().facts().flavor.as_deref())
}

fn plan_engine_label_for(plan: &Plan, policy: PlanPolicy) -> &'static str {
    policy.label_for_saved_flavor(plan.facts().flavor.as_deref())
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

pub fn share_in(view: PlanInput<'_>, node: &PlanNode) -> Option<f64> {
    view.step_share(node)
}

fn plan_with_policy(plan: &Plan, policy: PlanPolicy) -> PlanInput<'_> {
    PlanInput::for_policy(plan, policy)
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

fn format_ident_fallback(name: &str) -> String {
    if culprit_model::plan::is_plain_unquoted_plan_ident(name) {
        name.to_owned()
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
}

fn tree_node_label_for_grammar(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    let mut label = node.op.clone();
    if let Some(relation) = &node.names.relation {
        let has_non_plain = relation
            .catalog
            .iter()
            .chain(&relation.schema)
            .chain(std::iter::once(&relation.relation))
            .any(|part| !culprit_model::plan::is_plain_unquoted_plan_ident(part.as_str()));
        if node.object.is_none() || has_non_plain {
            label.push(' ');
            label.push_str(&culprit_model::plan::format_plan_relation_for_grammar(relation, grammar));
        } else if let Some(object) = &node.object {
            label.push(' ');
            label.push_str(object);
        }
    } else if let Some(object) = &node.object {
        label.push(' ');
        label.push_str(object);
    }
    if let Some(index) = &node.names.index {
        label.push_str(&format!(" ({})", culprit_model::plan::format_plan_ident_for_grammar(index.as_str(), grammar)));
    } else if let Some(index) = &node.index {
        label.push_str(&format!(" ({index})"));
    }
    label
}

pub fn format_plan_tree_in(view: PlanInput<'_>) -> String {
    format_plan_tree_for(view.wire(), view.policy())
}

fn format_plan_tree_for(plan: &Plan, policy: PlanPolicy) -> String {
    let grammar = policy.grammar();
    let own_times = culprit_model::plan::self_times(plan).map(|own| {
        let total: f64 = own.values().sum();
        (own, total)
    });
    let shares = own_times.is_none().then(|| shares::PlanShares::new(plan_with_policy(plan, policy)));
    let node_share = |node: &PlanNode| -> Option<f64> {
        if let Some((own, total)) = &own_times {
            return (*total > 0.0).then(|| own.get(&node.id).copied().unwrap_or(0.0) / *total);
        }
        shares.as_ref().and_then(|shares| shares.share(node))
    };
    fn visit(
        plan: &Plan,
        node: &PlanNode,
        depth: usize,
        grammar: &culprit_model::GrammarProfile,
        node_share: &dyn Fn(&PlanNode) -> Option<f64>,
        out: &mut String,
    ) {
        let cost = node_share(node)
            .map(|s| format!("{:>4}", culprit_model::format::percent(s)))
            .unwrap_or_else(|| "   -".into());
        let mut line = format!("{cost}  {}{}", "  ".repeat(depth), tree_node_label_for_grammar(node, grammar));
        if plan.weighed() {
            line.push_str(&format!("  rows est {}", culprit_model::format::count(node.est_rows_total())));
        }
        if let Some(actual) = node.act_rows {
            line.push_str(&format!(" actual {}", culprit_model::format::count(actual)));
        }
        if let Some(read) = node.rows_read {
            line.push_str(&format!(" read {}", culprit_model::format::count(read)));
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
            visit(plan, child, depth + 1, grammar, node_share, out);
        }
    }
    let mut out = String::new();
    visit(plan, &plan.root, 0, grammar, &node_share, &mut out);
    if let Some(note) = shares.as_ref().and_then(|shares| shares.note(None)) {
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
        culprit_model::format::count(plan.total_cost)
    }
}

pub fn table(node: &PlanNode) -> Option<String> {
    if let Some(relation) = &node.names.relation {
        return Some(format_ident_fallback(relation.relation.as_str()));
    }
    let object = node.object.as_deref()?;
    Some(
        culprit_model::sql::identifier_parts(object)
            .and_then(|mut parts| parts.pop())
            .unwrap_or_else(|| culprit_model::sql::clean_identifier(object)),
    )
}

pub fn table_for_grammar(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> Option<String> {
    if let Some(relation) = &node.names.relation {
        return Some(culprit_model::plan::format_plan_ident_for_grammar(relation.relation.as_str(), grammar));
    }
    let object = node.object.as_deref()?;
    Some(
        culprit_model::sql::identifier_parts(object)
            .and_then(|mut parts| parts.pop())
            .unwrap_or_else(|| culprit_model::sql::clean_identifier(object)),
    )
}

pub fn where_(node: &PlanNode) -> String {
    let index = node
        .names
        .index
        .as_ref()
        .map(|i| format_ident_fallback(i.as_str()))
        .or_else(|| node.index.clone());
    match (table(node), index) {
        (Some(t), Some(i)) => format!("{t} · {i}"),
        (Some(t), None) => t,
        (None, _) => node.detail.clone().unwrap_or_default(),
    }
}

pub fn where_for_grammar(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    let index = node
        .names
        .index
        .as_ref()
        .map(|i| culprit_model::plan::format_plan_ident_for_grammar(i.as_str(), grammar))
        .or_else(|| node.index.clone());
    match (table_for_grammar(node, grammar), index) {
        (Some(t), Some(i)) => format!("{t} · {i}"),
        (Some(t), None) => t,
        (None, _) => node.detail.clone().unwrap_or_default(),
    }
}

pub fn rows_text(node: &PlanNode) -> String {
    if node.facts().estimated_rows_unavailable {
        return node.act_rows.map_or_else(
            || t!("engine.export.unavailable"),
            |act| format!("{} → {}", t!("engine.export.unavailable"), culprit_model::format::count(act)),
        );
    }
    let est = node.est_rows_total();
    match node.act_rows {
        Some(act) => format!("{} → {}", culprit_model::format::count(est), culprit_model::format::count(act)),
        None => culprit_model::format::count(est),
    }
}

pub fn rows_phrase(node: &PlanNode) -> String {
    let Some(last) = rows_out(node) else { return t!("engine.export.row_count_unavailable") };
    t!("engine.export.rows_phrase", n = last.round(), rows = rows_text(node))
}

pub fn top_costs_in(view: PlanInput<'_>, limit: usize) -> Vec<(&PlanNode, f64)> {
    shares::PlanShares::new(view).top_costs(limit)
}

pub fn node_label(node: &PlanNode) -> String {
    match table(node) {
        Some(table) => t!("engine.export.step_on", op = &node.op, table = table),
        None => node.op.clone(),
    }
}

pub fn node_label_for_grammar(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    match table_for_grammar(node, grammar) {
        Some(table) => t!("engine.export.step_on", op = &node.op, table = table),
        None => node.op.clone(),
    }
}

pub fn export_plan_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &PlanWire<F>,
    title: &str,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    scope: PlanScope<'_, F, E>,
) -> Result<ExportFile> {
    let plan = scope.open(wire)?;
    let policy = plan.policy();
    let title = share_title(title, policy, options.redact);
    let stem = if options.redact { "plan".into() } else { file_stem(&title) };
    Ok(match format {
        ExportFormat::Html => ExportFile {
            name: format!("{stem}.html"),
            contents: plan_html_in(plan, &title, options, exported_at),
            format,
        },
        ExportFormat::Markdown => ExportFile {
            name: format!("{stem}.md"),
            contents: plan_markdown_in(plan, &title, options, exported_at),
            format,
        },
        ExportFormat::Native => {
            let missing_native =
                || Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint"));
            let raw = plan.wire().raw.as_deref().ok_or_else(missing_native)?;
            let contents = if options.redact {
                let cleaned = crate::clean(raw);
                let probe = crate::prepare(raw, &cleaned, false)?;
                let selected = crate::selected(&probe, PlanSource::Retained(wire.engine_id()), scope)
                    .map_err(crate::PlanReadError::into_error)?;
                let Some(Selected::Native(owner, registration)) = selected else { return Err(missing_native()) };
                scope.check_expected(owner.id, Some(wire.engine_id()))?;
                registration
                    .codec
                    .ok_or_else(missing_native)?
                    .redact_raw(raw, owner.policy)?
                    .ok_or_else(missing_native)?
            } else {
                raw.to_owned()
            };
            ExportFile { name: format!("{stem}.{}", native_extension(plan.wire())), contents, format }
        }
    })
}

fn share_title(title: &str, policy: PlanPolicy, redact: bool) -> Cow<'_, str> {
    if redact {
        Cow::Owned(culprit_model::sql::redact_prose_for_grammar(
            title,
            policy.grammar(),
            culprit_model::sql::ProseSource::User,
        ))
    } else {
        Cow::Borrowed(title)
    }
}

/// Borrowed identity of one comparison. This is neither serialized state nor native execution authority.
struct DiffExport<'a> {
    pub before: &'a Plan,
    pub after: &'a Plan,
    pub difference: &'a PlanDiff,
    pub before_name: &'a str,
    pub after_name: &'a str,
}

pub fn export_diff_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    (before, before_name): NamedPlan<'_, F>,
    (after, after_name): NamedPlan<'_, F>,
    catalogs: crate::CompareCatalogs<'_>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    scope: PlanScope<'_, F, E>,
) -> Result<ExportFile> {
    let [before_view, after_view] = scope.open_pair(before, after)?;
    let native = crate::compare::native_inputs(before, after, scope)?;
    let [before, after] = [before_view, after_view];
    let catalogs = catalogs.for_pair(before, after)?;
    let before_name = share_title(before_name, before.policy(), options.redact);
    let after_name = share_title(after_name, after.policy(), options.redact);
    let difference = if options.redact {
        crate::compare::compare_redacted_in(
            before,
            &before_name,
            after,
            &after_name,
            crate::plan_compare::ScenarioCatalogs::default(),
            native,
        )
    } else {
        let mut diff = crate::plan_diff::diff_for_admitted_pair(before, &before_name, after, &after_name, catalogs);
        if let Some(pair) = native {
            crate::plan_compare::append_native_scenario(&mut diff, &pair, [before, after], &before_name, &after_name);
        }
        diff
    };
    let comparison = DiffExport {
        before: before.wire(),
        after: after.wire(),
        difference: &difference,
        before_name: &before_name,
        after_name: &after_name,
    };
    render_diff_file(&comparison, format, options, exported_at, [before.policy(), after.policy()])
}

fn render_diff_file(
    comparison: &DiffExport<'_>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    policies: [PlanPolicy; 2],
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
