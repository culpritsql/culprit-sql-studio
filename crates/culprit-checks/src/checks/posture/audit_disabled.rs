//! The `audit-disabled` check: server or database audit logging is disabled.

use super::*;

posture_check!(
    AuditDisabledCheck: audit_disabled_info,
    "audit-disabled",
    server_posture, Auditing, decide = decide
);

pub fn audit_disabled_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        &DECLARATION,
        engines,
        t!("check.audit_disabled.info.title"),
        t!("check.audit_disabled.info.description"),
    )
}

struct Case {
    production: bool,
    product: &'static str,
}

fn decide(scan: &Scan<'_>, evidence: &Measurements) -> Option<Case> {
    (evidence.auditing_enabled == Some(false)).then(|| Case {
        production: scan.environment().is_production(),
        product: product_label(scan.engine(), scan.server()),
    })
}

fn metrics(_: &Case) -> Result<Vec<MetricEvidence>> {
    Ok(Vec::new())
}

fn judge(case: &Case) -> Verdict {
    let severity = if case.production { Severity::Medium } else { Severity::Low };
    verdict(severity, if case.production { Actionability::NeedsAttention } else { Actionability::OptionalImprovement })
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    Words {
        title: t!("check.audit_disabled.title", database = db),
        summary: t!("check.audit_disabled.summary", database = db, product = case.product),
        impact_label: t!("check.audit_disabled.impact"),
        fix: Some(Fix { summary: t!("check.audit_disabled.fix"), sql: None, cost: None }),
        verify: vec![t!("check.audit_disabled.verify")],
        ..Default::default()
    }
}
