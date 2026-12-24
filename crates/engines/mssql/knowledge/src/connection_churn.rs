//! What a login costs SQL Server, and when its counters show pooled reuse.

use culprit_check_kit::{
    Wording,
    connection_churn::{ConnectionChurnRule, ConnectionEvidence},
};
use culprit_model::{Fix, Platform, format, resources::signal_id, t};

pub static RULE: ConnectionChurnRule = ConnectionChurnRule {
    reported_from: |server| (!server.on(Platform::AzureSqlDatabase)).then_some(10.0),
    kept_open: |evidence| evidence.signal(signal_id::POOLED_REUSE).is_some_and(|percent| percent >= 90.0),
    explain,
    fix,
};

fn explain(evidence: &ConnectionEvidence<'_>) -> String {
    match evidence.signal(signal_id::POOLED_REUSE) {
        Some(percent) => {
            t!("check.connection_churn.detail.pooled_reuse", percent = format::digits(format!("{percent:.0}")))
        }
        None => t!("check.connection_churn.detail.mssql"),
    }
}

fn fix(_: &ConnectionEvidence<'_>, _: &Wording<'_>) -> Fix {
    Fix { summary: t!("check.connection_churn.fix.mssql"), sql: None, cost: None }
}
