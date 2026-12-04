//! The `password-auth-enabled` check: local/SQL password authentication remains enabled where managed identity (Entra / IAM) is available.

use super::*;
use crate::evidence::{PostureMeasure, Requirement as Evidence};
use culprit_core::t;

pub fn password_auth_enabled_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("password-auth-enabled").expect("declared check ID"),
        title: t!("check.password_auth_enabled.info.title"),
        category: Category::Posture,
        engines: engines.where_supported(|s| s.server_posture),
        requires: vec![],
        description: t!("check.password_auth_enabled.info.description"),
    }
}

check!(
    PasswordAuthEnabledCheck: password_auth_enabled_info, select = roster,
    decide = decide_password_auth, policy = admitted,
    render = render_password_auth,
    case<'s> = PasswordAuthCase,
    evidence = &[Evidence::Posture(PostureMeasure::PasswordAuth)],
);

pub struct PasswordAuthCase {
    product: &'static str,
    severity: Severity,
}

fn decide_password_auth(snapshot: &Snapshot, access: EngineAccess) -> Vec<PasswordAuthCase> {
    if !access.profile().check_support().server_posture {
        return Vec::new();
    }
    let Some(posture) = snapshot.posture() else {
        return Vec::new();
    };
    if posture.password_auth_enabled != Some(true) {
        return Vec::new();
    }
    let severity = if snapshot.environment.is_production() { Severity::Medium } else { Severity::Low };
    vec![PasswordAuthCase { severity, product: crate::signals::engine_name(snapshot, access) }]
}

fn render_password_auth(snapshot: &Snapshot, case: PasswordAuthCase) -> Finding {
    let db = &snapshot.server.database;
    let mut f = finding("password-auth-enabled", db, Category::Posture, subject(SubjectKind::Database, db));
    f.severity = case.severity;
    f.actionability = Actionability::OptionalImprovement;
    f.confidence = Confidence::High;
    f.title = t!("check.password_auth_enabled.title", database = db);
    f.summary = t!("check.password_auth_enabled.summary", database = db, product = case.product);
    f.impact.score = base_score(f.severity);
    f.impact.db_time_share = None;
    f.impact.time_ms_per_day = None;
    f.impact.set_label(t!("check.password_auth_enabled.impact"));
    f.fix = Some(Fix { summary: t!("check.password_auth_enabled.fix"), sql: None, cost: None });
    f.verify = vec![t!("check.password_auth_enabled.verify")];
    f
}
