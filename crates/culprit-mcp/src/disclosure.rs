//! Bind SQL publication to the grant checked for the operation's saved connection.

use culprit_core::{
    Dashboard, Drift, DriftKind, EngineId, Finding, IndexAdvice, ItemKind, ResolvedEngine, ResolvedReport, Result,
    TileKey, t,
};
use culprit_model::disclosure::{QueryAccess, SqlDisclosure, SqlFragment};
use culprit_workspace::{AgentAccess, agent::AgentConnectionMetadata};

struct CurrentGrant<'a>(&'a AgentConnectionMetadata);

impl QueryAccess for CurrentGrant<'_> {
    fn allows_original_sql(&self, owner: &EngineId) -> bool {
        &self.0.engine == owner && self.0.agent_access == AgentAccess::Query
    }
}

pub(super) fn for_current_grant(engine: ResolvedEngine, current: &AgentConnectionMetadata) -> SqlDisclosure {
    SqlDisclosure::at_publication(engine, &CurrentGrant(current))
}

/// Finding fixes don't carry evidence of the SQL grammar that produced them.
pub(super) fn unproven_fix_sql(sql: Option<&str>, policy: SqlDisclosure) -> Option<&str> {
    sql.filter(|_| policy.allows_original())
}

fn finding(source: &Finding, policy: SqlDisclosure) -> Finding {
    let mut finding = source.clone();
    finding.title = policy.opaque(&finding.title).into();
    finding.summary = policy.opaque(&finding.summary).into();
    finding.impact.label = policy.opaque(&finding.impact.label).into();
    for metric in &mut finding.metrics {
        metric.label = policy.opaque(&metric.label).into();
        mask_optional_text(&mut metric.text, policy);
    }
    for query in &mut finding.queries {
        mask_optional_text(&mut query.note, policy);
    }
    if let Some(fix) = &mut finding.fix {
        fix.summary = policy.opaque(&fix.summary).into();
        fix.sql = unproven_fix_sql(fix.sql.as_deref(), policy).map(str::to_owned);
        mask_optional_text(&mut fix.cost, policy);
    }
    for text in finding.base.verify.iter_mut().chain(&mut finding.base.caveats) {
        *text = policy.opaque(text).into();
    }
    finding
}

fn mask_optional_text(text: &mut Option<String>, policy: SqlDisclosure) {
    if let Some(value) = text {
        *value = policy.opaque(value).into();
    }
}

pub(super) fn dashboard(dashboard: &mut Dashboard, policy: SqlDisclosure) {
    if policy.allows_original() {
        return;
    }
    dashboard.headline = policy.opaque(&dashboard.headline).into();
    for tile in &mut dashboard.tiles {
        tile.takeaway = policy.opaque(&tile.takeaway).into();
        mask_optional_text(&mut tile.detail, policy);
        // Only the capability rows establish an engine-owned fix for the statistics tile.
        tile.fix_sql = if tile.key == TileKey::Statistics
            && tile.items.first().is_none_or(|item| item.kind != ItemKind::Capability)
        {
            unproven_fix_sql(tile.fix_sql.as_deref(), policy).map(str::to_owned)
        } else {
            tile.fix_sql.as_deref().map(|sql| policy.sql(sql).into_owned())
        };
        for item in &mut tile.items {
            item.label = policy.opaque(&item.label).into();
            mask_optional_text(&mut item.value, policy);
        }
        for metric in &mut tile.metrics {
            metric.label = policy.opaque(&metric.label).into();
            metric.text = policy.opaque(&metric.text).into();
        }
    }
}

pub(super) fn drift(drift: &mut Drift, a: SqlDisclosure, b: SqlDisclosure) {
    for item in &mut drift.items {
        if a.allows_original() && b.allows_original() {
            continue;
        }
        item.title.clone_from(&item.subject);
        let side = |text: &str, policy: SqlDisclosure| match item.kind {
            DriftKind::Index | DriftKind::Table => policy.sql(text).into_owned(),
            DriftKind::Setting | DriftKind::Column => policy.project(SqlFragment::Literal(text)).into_owned(),
            DriftKind::Version => text.to_owned(),
        };
        item.a = item.a.as_deref().map(|text| side(text, a));
        item.b = item.b.as_deref().map(|text| side(text, b));
        // A proposed statement can copy a definition from the opposite side.
        item.sql = None;
        item.sql_for = None;
    }
}

pub(super) fn index_advice(advice: &mut IndexAdvice, policy: SqlDisclosure) {
    if policy.allows_original() {
        return;
    }
    for candidate in &mut advice.candidates {
        candidate.reason = policy.opaque(&candidate.reason).into();
        candidate.sql = candidate.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
        candidate.filter = candidate.filter.as_deref().map(|sql| policy.sql(sql).into_owned());
        mask_optional_text(&mut candidate.write_cost, policy);
        for query in &mut candidate.queries {
            query.text = policy.sql(&query.text).into_owned();
        }
        for verification in &mut candidate.verify {
            *verification = policy.opaque(verification).into();
        }
    }
    for cleanup in &mut advice.cleanups {
        cleanup.reason = policy.opaque(&cleanup.reason).into();
        cleanup.sql = cleanup.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
        for caveat in &mut cleanup.caveats {
            *caveat = policy.opaque(caveat).into();
        }
    }
    for table in &mut advice.tables {
        table.reason = policy.opaque(&table.reason).into();
        table.sql = table.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
        for query in &mut table.queries {
            query.text = policy.sql(&query.text).into_owned();
        }
    }
    for note in &mut advice.notes {
        *note = policy.opaque(note).into();
    }
}

/// Render the selected finding and its original query links. A redacted export
/// never goes through the workspace's shared-report reanalysis.
pub(super) fn finding_markdown(
    report: &ResolvedReport<'_>,
    original: &Finding,
    policy: SqlDisclosure,
) -> Result<String> {
    use culprit_plans::export::markdown::{code, fence, footer, text};
    use std::fmt::Write as _;

    if policy.allows_original() {
        let options = culprit_workspace::export::ExportOptions { redact: false, notes: Vec::new() };
        return culprit_workspace::export::finding_markdown_in(report, original, &options);
    }

    let finding = finding(original, policy);
    let mut out = String::new();
    let _ = writeln!(out, "## {}\n", text(&finding.title));
    let severity = match finding.severity {
        culprit_core::Severity::Low => t!("cli.severity.low"),
        culprit_core::Severity::Medium => t!("cli.severity.medium"),
        culprit_core::Severity::High => t!("cli.severity.high"),
    };
    let _ = writeln!(out, "{} · {}\n", severity, finding.actionability.label());
    let _ = writeln!(out, "{}\n", text(&finding.summary));
    for metric in &finding.metrics {
        let _ = writeln!(out, "- {}: **{}**", text(&metric.label), text(&culprit_core::analysis::metric_text(metric)));
    }
    out.push('\n');
    if let Some(workload) = &report.snapshot().wire().workload {
        for query in finding.queries.iter().filter_map(|link| workload.query(&link.id)).take(3) {
            let _ = writeln!(out, "**{}**\n", t!("engine.export.query", id = code(&query.id)));
            fence(&mut out, "sql", &policy.sql(&query.text));
        }
    }
    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.fix"), text(&fix.summary));
        if let Some(sql) = &fix.sql {
            fence(&mut out, "sql", sql);
        }
    }
    if !finding.verify.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.how_to_verify"));
        for (index, step) in finding.verify.iter().enumerate() {
            let _ = writeln!(out, "{}. {}", index + 1, text(step));
        }
    }
    if !finding.caveats.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.before_you_act"));
        for caveat in &finding.caveats {
            let _ = writeln!(out, "- {}", text(caveat));
        }
    }
    footer(&mut out, Some(&finding.id), &chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string());
    Ok(out)
}
