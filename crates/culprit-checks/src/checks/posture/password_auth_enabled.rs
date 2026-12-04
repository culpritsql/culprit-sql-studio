//! The `password-auth-enabled` check: local/SQL password authentication remains enabled where managed identity (Entra / IAM) is available.

use super::*;

posture_check!(
    PasswordAuthEnabledCheck: password_auth_enabled_info,
    "password-auth-enabled",
    server_posture, PasswordAuth, decide = decide
);

pub fn password_auth_enabled_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        &DECLARATION,
        engines,
        t!("check.password_auth_enabled.info.title"),
        t!("check.password_auth_enabled.info.description"),
    )
}

struct Case {
    production: bool,
    product: &'static str,
}

fn decide(scan: &Scan<'_>, evidence: &Measurements) -> Option<Case> {
    (evidence.password_auth_enabled == Some(true)).then(|| Case {
        production: scan.environment().is_production(),
        product: product_label(scan.engine(), scan.server()),
    })
}

fn metrics(_: &Case) -> Result<Vec<MetricEvidence>> {
    Ok(Vec::new())
}

fn judge(case: &Case) -> Verdict {
    let severity = if case.production { Severity::Medium } else { Severity::Low };
    verdict(severity, Actionability::OptionalImprovement)
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    Words {
        title: t!("check.password_auth_enabled.title", database = db),
        summary: t!("check.password_auth_enabled.summary", database = db, product = case.product),
        impact_label: t!("check.password_auth_enabled.impact"),
        fix: Some(Fix { summary: t!("check.password_auth_enabled.fix"), sql: None, cost: None }),
        verify: vec![t!("check.password_auth_enabled.verify")],
        ..Default::default()
    }
}
