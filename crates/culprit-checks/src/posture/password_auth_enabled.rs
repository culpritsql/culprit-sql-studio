//! The `password-auth-enabled` check: local/SQL password authentication remains enabled where managed identity (Entra / IAM) is available.

use super::*;
use culprit_check_kit::evidence::requirements::{PostureMeasure, Requirement};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::OptIn,
    ..CheckDecl::new(
        SharedCheck::PasswordAuthEnabled,
        Category::Posture,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Posture(PostureMeasure::PasswordAuth)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.password_auth_enabled.info.title"),
            description: culprit_model::t!("check.password_auth_enabled.info.description"),
        },
    )
});

posture_rule!(decide);

pub struct Case {
    production: bool,
    product: &'static str,
}

fn decide(scan: &Scan<'_>, evidence: &PostureSnapshot) -> Option<Case> {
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
