//! What a new connection costs MySQL and MariaDB, and the thread cache that makes one cheaper.

use culprit_check_kit::{
    Wording,
    connection_churn::{AcceptedConnections, ConnectionChurnRule, ConnectionEvidence},
};
use culprit_model::{Fix, SettingValue, SuggestedSql, format, resources::signal_id, t};

/// A thread cache this large is enough: the fix raises a smaller one to it, never lowers one.
const THREAD_CACHE: f64 = 64.0;

pub static RULE: ConnectionChurnRule =
    ConnectionChurnRule { reported_from: |_| Some(10.0), kept_open: |_| false, accepted, explain, fix };

fn accepted(connections: &AcceptedConnections<'_>) -> String {
    let AcceptedConnections { product, ago, rate } = *connections;
    t!("check.connection_churn.accepted.mysql", engine = product, ago = ago, rate = rate)
}

fn explain(evidence: &ConnectionEvidence<'_>) -> String {
    match evidence.signal(signal_id::THREAD_CACHE_MISSES) {
        Some(percent) => {
            t!("check.connection_churn.detail.thread_cache_misses", percent = format::digits(format!("{percent:.0}")))
        }
        None => t!("check.connection_churn.detail.mysql"),
    }
}

fn fix(evidence: &ConnectionEvidence<'_>, wording: &Wording<'_>) -> Fix {
    let kept = evidence
        .settings
        .iter()
        .find(|setting| setting.name.eq_ignore_ascii_case("thread_cache_size"))
        .and_then(|setting| setting.value.trim().parse::<f64>().ok());
    if let Some(threads) = kept.filter(|threads| *threads >= THREAD_CACHE) {
        return Fix {
            summary: t!("check.connection_churn.fix.mysql_cache_kept", threads = format::count(threads)),
            sql: None,
            cost: None,
        };
    }
    let change = wording.setting_change("thread_cache_size", &SettingValue::number(THREAD_CACHE as i64));
    Fix {
        summary: t!("check.connection_churn.fix.mysql_thread_cache", how = &change.how),
        sql: change.sql.map(SuggestedSql::advice),
        cost: None,
    }
}
