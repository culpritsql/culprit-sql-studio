//! Bind SQL publication to the grant checked for the operation's saved connection.

use std::collections::BTreeMap;

use culprit_core::{Drift, Finding, IndexAdvice, ResolvedReport, Verification};
use culprit_model::disclosure::{QueryAccess, SqlDisclosure};
use culprit_model::{EngineId, ResolvedEngine, Roster, error::Result, t};
use culprit_workspace::{
    AgentAccess,
    agent::AgentConnectionMetadata,
    presentation::mask::{IdentityMasker, mask_finding_id},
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
pub(super) fn unproven_fix_sql(
    sql: Option<&culprit_model::SuggestedSql>,
    policy: SqlDisclosure,
) -> Result<Option<String>> {
    sql.filter(|_| policy.allows_original()).map(|value| policy.present_suggested(value)).transpose()
}

pub(super) fn verification(
    verification: &mut Verification,
    masked_finding_ids: &BTreeMap<String, String>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    culprit_workspace::presentation::disclosure::verification(verification, Some(masked_finding_ids), policy, masker);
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
    // Workspace binds the advice owner and bounds previews for both granted and redacted reads.
    let known: BTreeMap<String, String> = findings
        .filter(|_| !policy.allows_original())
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
    findings::project_with(&mut finding, policy, FixSql::Unproven, masker)?;
    let mut out = String::new();
    let _ = writeln!(out, "## {}\n", text(&finding.title));
    let severity = match finding.severity {
        culprit_model::Severity::Low => t!("cli.severity.low"),
        culprit_model::Severity::Medium => t!("cli.severity.medium"),
        culprit_model::Severity::High => t!("cli.severity.high"),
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
            fence(&mut out, "sql", &policy.present_suggested(sql)?);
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
