//! Bind SQL publication to the grant checked for the operation's saved connection.

use std::collections::BTreeMap;

use culprit_core::{
    Dashboard, Drift, EngineId, Finding, IndexAdvice, ItemKind, ResolvedEngine, ResolvedReport, Result, Roster,
    TileKey, Verification, VerifyStatus, t,
};
use culprit_model::{
    REDACTED_PLACEHOLDER, SensitiveKind,
    disclosure::{QueryAccess, SqlDisclosure},
};
use culprit_workspace::{
    AgentAccess,
    agent::AgentConnectionMetadata,
    presentation::mask::{IdentityMasker, is_timestamp_scan_id, mask_finding_id, mask_finding_id_str},
};

struct CurrentGrant<'a>(&'a AgentConnectionMetadata);

impl QueryAccess for CurrentGrant<'_> {
    fn allows_original_sql(&self, owner: &EngineId) -> bool {
        &self.0.engine == owner && self.0.agent_access == AgentAccess::Query
    }
}

pub(super) fn for_current_grant(engine: ResolvedEngine, current: &AgentConnectionMetadata) -> SqlDisclosure {
    SqlDisclosure::at_publication(engine, &CurrentGrant(current))
}

/// Withhold fixes that carry no evidence of the SQL grammar that produced them.
pub(super) fn unproven_fix_sql(sql: Option<&str>, policy: SqlDisclosure) -> Option<&str> {
    sql.filter(|_| policy.allows_original())
}

fn mask_optional_text(text: &mut Option<String>, policy: SqlDisclosure) {
    if let Some(value) = text {
        *value = policy.opaque(value).into();
    }
}

pub(super) fn dashboard(
    dashboard: &mut Dashboard,
    engine: ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    findings: Option<&[Finding]>,
) {
    if policy.allows_original() {
        return;
    }
    let known: BTreeMap<String, String> = findings
        .into_iter()
        .flatten()
        .map(|f| (f.id.to_string(), mask_finding_id(f, policy, masker).to_string()))
        .collect();
    let known_ref = (!known.is_empty()).then_some(&known);
    dashboard.product = culprit_workspace::presentation::disclosure::sanitize_product_label(&dashboard.product, engine);
    dashboard.database = masker.mask_if(policy, SensitiveKind::DatabaseName, &dashboard.database);
    if !is_timestamp_scan_id(&dashboard.report_id) {
        dashboard.report_id = masker.mask(SensitiveKind::ScanId, &dashboard.report_id);
    }
    mask_optional_text(&mut dashboard.coverage, policy);
    dashboard.headline = policy.opaque(&dashboard.headline).into();
    for tile in &mut dashboard.tiles {
        tile.takeaway = policy.opaque(&tile.takeaway).into();
        mask_optional_text(&mut tile.detail, policy);
        // The statistics tile copies SQL from a finding or a capability action. Neither carries grammar proof.
        tile.fix_sql = if tile.key == TileKey::Statistics {
            unproven_fix_sql(tile.fix_sql.as_deref(), policy).map(str::to_owned)
        } else {
            tile.fix_sql.as_deref().map(|sql| policy.sql(sql).into_owned())
        };
        for item in &mut tile.items {
            item.label = policy.opaque(&item.label).into();
            mask_optional_text(&mut item.value, policy);
            if let Some(finding_id) = &mut item.finding_id {
                *finding_id = mask_finding_id_str(finding_id, policy, masker, known_ref);
            }
            match item.kind {
                ItemKind::Finding => {
                    item.id = mask_finding_id_str(&item.id, policy, masker, known_ref);
                }
                ItemKind::Session => {
                    item.id = masker.mask(SensitiveKind::SessionId, &item.id);
                }
                ItemKind::IndexAdd | ItemKind::IndexCleanup | ItemKind::Deadlock => {
                    item.id = masker.mask(SensitiveKind::NativeIdentity, &item.id);
                }
                ItemKind::Query
                | ItemKind::Wait
                | ItemKind::Signal
                | ItemKind::Rule
                | ItemKind::PlanChange
                | ItemKind::Capability => {}
            }
        }
        for metric in &mut tile.metrics {
            metric.label = policy.opaque(&metric.label).into();
            metric.text = policy.opaque(&metric.text).into();
        }
    }
}

pub(super) fn verification(
    verification: &mut Verification,
    masked_finding_ids: &BTreeMap<String, String>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    if policy.allows_original() {
        return;
    }
    for report_id in [&mut verification.before_report_id, &mut verification.after_report_id] {
        if let Some(id) = report_id
            && !is_timestamp_scan_id(id)
        {
            *id = masker.mask(SensitiveKind::ScanId, id);
        }
    }
    for finding in &mut verification.findings {
        if finding.status == VerifyStatus::Unknown && finding.before.is_none() && finding.after.is_none() {
            finding.id = "[unknown]".into();
            finding.title = REDACTED_PLACEHOLDER.into();
            mask_optional_text(&mut finding.note, policy);
            continue;
        }
        finding.id = masked_finding_ids.get(&finding.id).cloned().unwrap_or_else(|| "[unknown]".into());
        finding.title = policy.opaque(&finding.title).to_owned();
        mask_optional_text(&mut finding.before, policy);
        mask_optional_text(&mut finding.after, policy);
        mask_optional_text(&mut finding.note, policy);
    }
    for finding in &mut verification.new_findings {
        finding.id = masked_finding_ids.get(&finding.id).cloned().unwrap_or_else(|| "[unknown]".into());
        finding.title = policy.opaque(&finding.title).to_owned();
        mask_optional_text(&mut finding.before, policy);
        mask_optional_text(&mut finding.after, policy);
        mask_optional_text(&mut finding.note, policy);
    }
}

pub(super) fn drift(
    drift: &mut Drift,
    a: SqlDisclosure,
    b: SqlDisclosure,
    masker_a: &IdentityMasker<'_>,
    masker_b: &IdentityMasker<'_>,
    roster: &Roster,
) -> Result<()> {
    culprit_workspace::presentation::disclosure::drift(drift, a, b, masker_a, masker_b, roster)
}

pub(super) fn index_advice(
    advice: &mut IndexAdvice,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    findings: Option<&[Finding]>,
    roster: &Roster,
) -> Result<()> {
    if policy.allows_original() {
        return Ok(());
    }
    let known: BTreeMap<String, String> = findings
        .into_iter()
        .flatten()
        .map(|f| (f.id.to_string(), mask_finding_id(f, policy, masker).to_string()))
        .collect();
    let known_ref = (!known.is_empty()).then_some(&known);
    culprit_workspace::presentation::disclosure::index_advice(advice, policy, masker, known_ref, roster)
}

/// Render the selected finding and its original query links. A redacted export
/// never goes through the workspace's shared-report reanalysis.
pub(super) fn finding_markdown(
    report: &ResolvedReport<'_>,
    original: &Finding,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<String> {
    use culprit_plans::export::markdown::{code, fence, footer, text};
    use std::fmt::Write as _;

    if policy.allows_original() {
        let options = culprit_workspace::export::ExportOptions { redact: false, notes: Vec::new() };
        return culprit_workspace::export::finding_markdown_in(report, original, &options);
    }

    let mut finding = original.clone();
    use culprit_workspace::presentation::findings::{self, FixSql};
    findings::project_with(&mut finding, policy, FixSql::Unproven, masker);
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
        let _ = writeln!(
            out,
            "- {}: **{}**",
            text(&metric.label),
            text(&culprit_core::analysis::metric_text_in(metric, report.snapshot().policies()))
        );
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
