//! The `unencrypted-connections` check: TLS transport encryption is not enforced or unencrypted client sessions are active.

use super::*;
use culprit_check_kit::evidence::requirements::{PostureMeasure, Requirement};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::OptIn,
    ..CheckDecl::new(
        SharedCheck::UnencryptedConnections,
        Category::Posture,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Posture(PostureMeasure::TransportEncryption)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.unencrypted_connections.info.title"),
            description: culprit_model::t!("check.unencrypted_connections.info.description"),
        },
    )
});

posture_rule!(decide);

pub struct Case {
    production: bool,
    unencrypted_sessions: Option<u64>,
    min_tls_version: Option<String>,
}

fn decide(scan: &Scan<'_>, evidence: &PostureSnapshot) -> Option<Case> {
    if !scan.engine().abilities().sessions {
        return None;
    }
    let unencrypted_sessions = evidence.unencrypted_sessions.filter(|n| *n > 0);
    (evidence.tls_enforced == Some(false) || unencrypted_sessions.is_some()).then(|| Case {
        production: scan.environment().is_production(),
        unencrypted_sessions,
        min_tls_version: evidence.min_tls_version.clone(),
    })
}

fn metrics(case: &Case) -> Result<Vec<MetricEvidence>> {
    case.unencrypted_sessions
        .into_iter()
        .map(|count| number("check.unencrypted_connections.metric.sessions", count as f64, Unit::Count))
        .collect()
}

fn judge(case: &Case) -> Verdict {
    let severity =
        if case.production || case.unencrypted_sessions.is_some() { Severity::High } else { Severity::Medium };
    verdict(severity, Actionability::NeedsAttention)
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    let title = match case.unencrypted_sessions {
        Some(count) => {
            t!("check.unencrypted_connections.title.sessions", database = db, count = format::count(count as f64))
        }
        None => t!("check.unencrypted_connections.title.policy", database = db),
    };
    let summary = match (case.unencrypted_sessions, &case.min_tls_version) {
        (Some(count), _) => {
            t!("check.unencrypted_connections.summary.sessions", database = db, count = format::count(count as f64))
        }
        (None, Some(ver)) => t!("check.unencrypted_connections.summary.tls_version", database = db, version = ver),
        (None, None) => t!("check.unencrypted_connections.summary.not_enforced", database = db),
    };
    Words {
        title,
        summary,
        impact_label: t!("check.unencrypted_connections.impact"),
        metric_labels: case
            .unencrypted_sessions
            .into_iter()
            .map(|_| t!("check.unencrypted_connections.metric.sessions"))
            .collect(),
        fix: Some(Fix { summary: t!("check.unencrypted_connections.fix"), sql: None, cost: None }),
        verify: vec![t!("check.unencrypted_connections.verify")],
        ..Default::default()
    }
}
