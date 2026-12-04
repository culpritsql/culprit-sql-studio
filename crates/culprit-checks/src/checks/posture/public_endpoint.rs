//! The `public-endpoint` check: database server exposes a public network endpoint instead of private-only connectivity.

use super::*;
use crate::evidence::{PostureMeasure, Requirement as Evidence};
use culprit_core::t;

pub fn public_endpoint_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("public-endpoint").expect("declared check ID"),
        title: t!("check.public_endpoint.info.title"),
        category: Category::Posture,
        engines: engines.where_supported(|s| s.network_and_backup_posture),
        requires: vec![],
        description: t!("check.public_endpoint.info.description"),
    }
}

check!(
    PublicEndpointCheck: public_endpoint_info, select = roster,
    decide = decide_public_endpoint, policy = admitted,
    render = render_public_endpoint,
    case<'s> = PublicEndpointCase,
    evidence = &[Evidence::Posture(PostureMeasure::PublicEndpoint)],
);

pub struct PublicEndpointCase {
    product: &'static str,
    severity: Severity,
}

fn decide_public_endpoint(snapshot: &Snapshot, access: EngineAccess) -> Vec<PublicEndpointCase> {
    if !access.profile().abilities().sessions {
        return Vec::new();
    }
    let Some(posture) = snapshot.posture() else {
        return Vec::new();
    };
    if posture.public_network_access != Some(true) {
        return Vec::new();
    }
    let severity = if snapshot.environment.is_production() { Severity::High } else { Severity::Medium };
    vec![PublicEndpointCase { severity, product: crate::signals::engine_name(snapshot, access) }]
}

fn render_public_endpoint(snapshot: &Snapshot, case: PublicEndpointCase) -> Finding {
    let db = &snapshot.server.database;
    let mut f = finding("public-endpoint", db, Category::Posture, subject(SubjectKind::Database, db));
    f.severity = case.severity;
    f.actionability = if snapshot.environment.is_production() {
        Actionability::NeedsAttention
    } else {
        Actionability::OptionalImprovement
    };
    f.confidence = Confidence::High;
    f.title = t!("check.public_endpoint.title", database = db);
    f.summary = t!("check.public_endpoint.summary", database = db, product = case.product);
    f.impact.score = base_score(f.severity);
    f.impact.db_time_share = None;
    f.impact.time_ms_per_day = None;
    f.impact.set_label(t!("check.public_endpoint.impact"));
    f.fix = Some(Fix { summary: t!("check.public_endpoint.fix"), sql: None, cost: None });
    f.verify = vec![t!("check.public_endpoint.verify")];
    f
}
