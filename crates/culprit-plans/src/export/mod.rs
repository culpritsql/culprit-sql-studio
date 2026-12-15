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

const PREDICATE_CHARS: usize = 160;

fn clip_inline(text: &str, grammar: &culprit_model::GrammarProfile) -> String {
    culprit_model::sql::scanner::one_line_template(text, grammar, PREDICATE_CHARS)
}

#[test]
fn plan_tree_clips_predicates_before_a_long_identifier() {
    let grammar = crate::redact::test_double_quote_grammar();
    let predicate = format!("orders.customer_id = ? AND {} = ?", "long_column".repeat(17));
    assert_eq!(clip_inline(&predicate, grammar), "orders.customer_id = ? AND…");
    assert_eq!(clip_inline("orders.customer_id = ?", grammar), "orders.customer_id = ?");
}

fn tree_node_label_for_grammar(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    let mut label = node.op.clone();
    if let Some(relation) = &node.names.relation {
        let has_non_plain = relation
            .catalog
            .iter()
            .chain(&relation.schema)
            .chain(std::iter::once(&relation.relation))
            .any(|part| !grammar.is_regular_identifier(part.as_str()));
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
            line.push_str(&format!("  seek: {}", clip_inline(seek, grammar)));
        }
        if let Some(filter) = &node.predicate {
            line.push_str(&format!("  filter: {}", clip_inline(filter, grammar)));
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
    let stem = if options.redact { "plan".into() } else { file_stem(title) };
    Ok(match format {
        ExportFormat::Html => ExportFile {
            name: format!("{stem}.html"),
            contents: plan_html_in(plan, title, options, exported_at),
            format,
        },
        ExportFormat::Markdown => ExportFile {
            name: format!("{stem}.md"),
            contents: plan_markdown_in(plan, title, options, exported_at),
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

fn author_text(text: &str, grammar: &culprit_model::GrammarProfile) -> String {
    culprit_model::sql::redact_prose_for_grammar(text, grammar, culprit_model::sql::ProseSource::User)
}

fn share_title(title: &str, policy: PlanPolicy, redact: bool) -> Cow<'_, str> {
    if redact { Cow::Owned(author_text(title, policy.grammar())) } else { Cow::Borrowed(title) }
}

// ExportOptions can arrive directly from a client. Even when a note refers to a known operator,
// its free text has the same authority as a caller-supplied share title.
fn share_notes<'a>(options: &'a ExportOptions, grammar: &culprit_model::GrammarProfile) -> Cow<'a, [ExportNote]> {
    if !options.redact {
        return Cow::Borrowed(&options.notes);
    }
    let project = |text: &str| author_text(text, grammar);
    Cow::Owned(
        options
            .notes
            .iter()
            .map(|note| ExportNote {
                title: project(&note.title),
                detail: note.detail.as_deref().map(project),
                fix: note.fix.as_deref().map(project),
                node: note.node,
            })
            .collect(),
    )
}

/// Borrowed identity of one comparison. This is neither serialized state nor native execution authority.
pub(crate) struct DiffExport<'a> {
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

/// Mask free-form prose in a [`PlanDiff`] under `policy` before unauthenticated or redacted publication.
pub fn diff_for_publication(mut diff: PlanDiff, policy: culprit_model::disclosure::SqlDisclosure) -> PlanDiff {
    for line in &mut diff.headlines {
        *line = policy.opaque(line).into();
    }
    for change in &mut diff.changes {
        change.title = policy.opaque(&change.title).into();
        change.detail = change.detail.as_deref().map(|text| policy.opaque(text).into());
    }
    for scenario in &mut diff.scenarios {
        scenario.title = policy.opaque(&scenario.title).into();
        scenario.detail = scenario.detail.as_deref().map(|text| policy.opaque(text).into());
    }
    diff
}

/// Mask caller-supplied export notes for an already-published plan projection (`options.redact = false`).
pub fn projected_options(
    mut options: ExportOptions,
    policy: culprit_model::disclosure::SqlDisclosure,
) -> ExportOptions {
    for note in &mut options.notes {
        note.title = policy.opaque(&note.title).into();
        note.detail = note.detail.as_deref().map(|text| policy.opaque(text).into());
        note.fix = note.fix.as_deref().map(|text| policy.opaque(text).into());
    }
    options.redact = false;
    options
}

/// Export a single plan under unauthenticated/redacted publication rules (refusing `ExportFormat::Native`).
pub fn export_published_plan_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &PlanWire<F>,
    title: &str,
    format: ExportFormat,
    options: ExportOptions,
    exported_at: &str,
    scope: PlanScope<'_, F, E>,
) -> Result<ExportFile> {
    let admitted = scope.open(plan)?;
    if format == ExportFormat::Native {
        return Err(Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint")));
    }
    let policy = culprit_model::disclosure::SqlDisclosure::redacted(admitted.policy());
    let published = culprit_model::disclosure::publish_plan(plan, policy)?;
    crate::export_plan_in(
        &published,
        policy.opaque(title),
        format,
        &projected_options(options, policy),
        exported_at,
        scope,
    )
}

/// Published comparison summary rendered to HTML or Markdown without retaining the two source plans.
pub struct ComparisonSummary {
    pub title: String,
    pub headlines: Vec<String>,
    pub changes: Vec<String>,
    pub notes: Vec<String>,
}

impl ComparisonSummary {
    pub fn markdown(&self, now: &str) -> String {
        use std::fmt::Write as _;
        let mut document = format!("## {}\n\n", markdown::text(&self.title));
        markdown::redaction_note(&mut document, &ExportOptions::default());
        for headline in &self.headlines {
            let _ = writeln!(document, "- {}", markdown::text(headline));
        }
        if !self.changes.is_empty() {
            let _ = writeln!(document, "\n### {}\n", t!("engine.export.what_changed"));
        }
        for item in self.changes.iter().chain(&self.notes) {
            let _ = writeln!(document, "- {}", markdown::text(item));
        }
        markdown::footer(&mut document, None, now);
        document
    }

    pub fn html(&self, now: &str) -> String {
        use std::fmt::Write as _;
        let mut body = format!("<h1>{}</h1>", svg::escape(&self.title));
        for headline in &self.headlines {
            let _ = write!(body, "<p>{}</p>", svg::escape(headline));
        }
        for (heading, items) in
            [(t!("engine.export.what_changed"), &self.changes), (t!("engine.export.insights"), &self.notes)]
        {
            if items.is_empty() {
                continue;
            }
            let _ = write!(body, "<h2>{}</h2><ul>", svg::escape(&heading));
            for item in items {
                let _ = write!(body, "<li>{}</li>", svg::escape(item));
            }
            body.push_str("</ul>");
        }
        html::page(&self.title, &[], &body, &ExportOptions::default(), now)
    }
}

/// Export a plan comparison under unauthenticated/redacted publication rules (refusing `ExportFormat::Native`).
pub fn export_published_diff_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    (before_plan, name_a): NamedPlan<'_, F>,
    (after_plan, name_b): NamedPlan<'_, F>,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at: &str,
    scope: PlanScope<'_, F, E>,
) -> Result<ExportFile> {
    let [a, b] = scope.open_pair(before_plan, after_plan)?;
    type Render = fn(&ComparisonSummary, &str) -> String;
    let (name, render): (&str, Render) = match format {
        ExportFormat::Html => ("plan-comparison.html", ComparisonSummary::html),
        ExportFormat::Markdown => ("plan-comparison.md", ComparisonSummary::markdown),
        ExportFormat::Native => {
            return Err(Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint")));
        }
    };
    let a_policy = culprit_model::disclosure::SqlDisclosure::redacted(a.policy());
    let b_policy = culprit_model::disclosure::SqlDisclosure::redacted(b.policy());
    let before = a_policy.opaque(name_a);
    let after = b_policy.opaque(name_b);
    let diff = crate::compare_in((before_plan, before), (after_plan, after), crate::CompareCatalogs::default(), scope)?;
    let diff = diff_for_publication(diff, a_policy);
    let summary = ComparisonSummary {
        title: t!("engine.export.plan_comparison", a = before, b = after),
        headlines: diff.headlines,
        changes: diff
            .changes
            .into_iter()
            .map(|change| format!("{} · {}", markdown::change_word(change.kind), change.title))
            .collect(),
        notes: options.notes.iter().map(|note| a_policy.opaque(&note.title).to_owned()).collect(),
    };
    Ok(ExportFile { name: name.into(), contents: render(&summary, exported_at), format })
}
