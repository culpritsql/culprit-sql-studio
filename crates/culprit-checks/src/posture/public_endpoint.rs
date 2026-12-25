//! The `public-endpoint` check: database server exposes a public network endpoint instead of private-only connectivity.

use super::*;
use culprit_check_kit::evidence::requirements::{PostureMeasure, Requirement};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::OptIn,
    ..CheckDecl::new(
        SharedCheck::PublicEndpoint,
        Category::Posture,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Posture(PostureMeasure::PublicEndpoint)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.public_endpoint.info.title"),
            description: culprit_model::t!("check.public_endpoint.info.description"),
        },
    )
});

posture_rule!(decide);

pub struct Case {
    production: bool,
    product: &'static str,
}

fn decide(scan: &Scan<'_>, evidence: &PostureSnapshot) -> Option<Case> {
    if !scan.engine().abilities().sessions {
        return None;
    }
    (evidence.public_network_access == Some(true)).then(|| Case {
        production: scan.environment().is_production(),
        product: product_label(scan.engine(), scan.server()),
    })
}

fn metrics(_: &Case) -> Result<Vec<MetricEvidence>> {
    Ok(Vec::new())
}

fn judge(case: &Case) -> Verdict {
    let severity = if case.production { Severity::High } else { Severity::Medium };
    verdict(severity, if case.production { Actionability::NeedsAttention } else { Actionability::OptionalImprovement })
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    Words {
        title: t!("check.public_endpoint.title", database = db),
        summary: t!("check.public_endpoint.summary", database = db, product = case.product),
        impact_label: t!("check.public_endpoint.impact"),
        fix: Some(Fix { summary: t!("check.public_endpoint.fix"), sql: None, cost: None }),
        verify: vec![t!("check.public_endpoint.verify")],
        ..Default::default()
    }
}
