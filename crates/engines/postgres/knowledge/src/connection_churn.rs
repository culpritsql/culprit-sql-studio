//! What a new connection costs PostgreSQL, and when its sessions last too long to be one per request.

use culprit_check_kit::{
    Wording,
    connection_churn::{AcceptedConnections, ConnectionChurnRule, ConnectionEvidence},
};
use culprit_model::{Fix, format, t};

pub static RULE: ConnectionChurnRule = ConnectionChurnRule {
    reported_from: |_| Some(2.0),
    kept_open: |evidence| evidence.session_length().is_some_and(|seconds| seconds >= 60.0),
    accepted,
    explain,
    fix,
};

fn accepted(connections: &AcceptedConnections<'_>) -> String {
    let AcceptedConnections { product, ago, rate } = *connections;
    t!("check.connection_churn.accepted.postgres", engine = product, ago = ago, rate = rate)
}

fn explain(evidence: &ConnectionEvidence<'_>) -> String {
    let cost = t!("check.connection_churn.detail.postgres");
    match evidence.session_length() {
        Some(seconds) => {
            [cost, t!("check.connection_churn.detail.session_length", length = format::duration(seconds * 1000.0))]
                .join(" ")
        }
        None => cost,
    }
}

fn fix(_: &ConnectionEvidence<'_>, _: &Wording<'_>) -> Fix {
    Fix { summary: t!("check.connection_churn.fix.postgres"), sql: None, cost: None }
}
