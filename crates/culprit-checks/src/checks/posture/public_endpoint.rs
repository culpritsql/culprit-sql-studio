//! The `public-endpoint` check: database server exposes a public network endpoint instead of private-only connectivity.

use super::*;

posture_check!(
    PublicEndpointCheck: public_endpoint_info,
    "public-endpoint",
    network_posture, PublicEndpoint, decide = decide
);

pub fn public_endpoint_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        &DECLARATION,
        engines,
        t!("check.public_endpoint.info.title"),
        t!("check.public_endpoint.info.description"),
    )
}

struct Case {
    production: bool,
    product: &'static str,
}

fn decide(scan: &Scan<'_>, evidence: &Measurements) -> Option<Case> {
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
