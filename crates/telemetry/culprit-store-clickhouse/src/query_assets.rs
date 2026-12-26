//! Parameterized read helpers above the shared eligibility templates. No native detector is implemented in SQL.
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    query_helpers::{
        QueryExample, QueryHelperAssets, QueryHelperBinding, listed, render_friendly_query, statuses_that_show_absence,
    },
    ranked_answers::SHOWN_FIRST,
    semantics::{EligibilityScope, NAMESPACE_QUERY_STREAMS},
};
use culprit_model::{Result, error_detail::DeliveryProblem};
pub(crate) fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}
fn split(text: &str) -> impl Iterator<Item = String> {
    text.split(";\n\n").filter(|part| !part.trim().is_empty()).map(|part| part.trim().trim_end_matches(';').to_string())
}
pub fn configured(binding: QueryHelperBinding) -> Result<QueryHelperAssets> {
    binding.validate()?;
    let catalog = SchemaCatalog::new()?;
    if binding.schema_digest != catalog.digest() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let mut commands = vec![eligibility::published(&catalog, EligibilityScope::Namespace)];
    for stream in NAMESPACE_QUERY_STREAMS {
        let schema = catalog.get(stream)?;
        commands.push(eligibility::eligible(schema, EligibilityScope::Namespace));
        commands.push(eligibility::rows(schema, EligibilityScope::Namespace, false));
    }
    let deadlocks = catalog.get(culprit_protocol::TelemetryStream::DeadlockEvents)?;
    commands.push(eligibility::eligible(deadlocks, EligibilityScope::Namespace));
    commands.push(eligibility::rows(deadlocks, EligibilityScope::Namespace, true));
    let analyzer = |field: &str| {
        format!(
            "JSONExtractString({field},'component')={} AND JSONExtractString({field},'version')={} AND JSONExtractString({field},'revision')={}",
            literal(&binding.policy.analyzer.component),
            literal(binding.policy.analyzer.version.as_deref().unwrap_or_default()),
            literal(binding.policy.analyzer.revision.as_deref().unwrap_or_default())
        )
    };
    let history = culprit_model::parse_utc_instant(&binding.policy.history_from)
        .ok()
        .and_then(|at| at.timestamp_nanos_opt())
        .ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    let history = format!("fromUnixTimestamp64Nano({history})");
    let text = render_friendly_query(
        include_str!("sql/friendly.sql"),
        &[
            ("$N", binding.policy.name.clone()),
            ("$CONTRACT", literal(&binding.contract_id)),
            ("$STORE", literal(&binding.recovery_store_id)),
            ("$FROM", history.clone()),
            ("$HEADER_ANALYZER_MATCH", analyzer("JSONExtractRaw(Header,'analyzer')")),
            ("$ANALYZER_MATCH", analyzer("Analyzer")),
            ("$RULES", literal(&binding.policy.rules_version)),
            ("$SHOWN_FIRST", SHOWN_FIRST.into()),
            ("$REGRESSION_CHECKS", listed(&binding.policy.regression_checks, |check| Ok(literal(check)))?),
            ("$CONCLUSIVE_IF_LIMITED", statuses_that_show_absence(true, |status| Ok(literal(status)))?),
            ("$CONCLUSIVE", statuses_that_show_absence(false, |status| Ok(literal(status)))?),
        ],
    )?;
    commands.extend(split(&text));
    commands.extend(query_store::commands(&catalog, &binding, &history)?);
    commands.extend(answers::commands(&catalog, &binding, &history, &analyzer("Analyzer"))?);
    let n = &binding.policy.name;
    let args = "resource='orders',from=now64(9)-INTERVAL 1 HOUR,until=now64(9),asof=now64(9)";
    let mut examples = vec![
        QueryExample { name: "resources", query: format!("SELECT * FROM {n}Resources(asof=now64(9))") },
        QueryExample {
            name: "status",
            query: format!("SELECT * FROM {n}Status(resource='orders',asof=now64(9),max_age_seconds=1800)"),
        },
        QueryExample {
            name: "answers",
            query: format!(
                "SELECT * FROM {n}Answers(resource='orders',window_from=now64(9)-INTERVAL 1 DAY,window_until=now64(9))"
            ),
        },
        QueryExample { name: "incidents", query: format!("SELECT * FROM {n}Incidents({args})") },
        QueryExample { name: "history", query: format!("SELECT * FROM {n}IncidentHistory({args})") },
        QueryExample { name: "findings", query: format!("SELECT * FROM {n}Findings({args})") },
        QueryExample { name: "finding-history", query: format!("SELECT * FROM {n}FindingHistory({args})") },
        QueryExample { name: "changes", query: format!("SELECT * FROM {n}Changes({args})") },
        QueryExample {
            name: "new-recorded-incident-alert",
            query: format!(
                "SELECT * FROM {n}NewIncidents(resource='orders',from=now64(9)-INTERVAL 5 MINUTE,until=now64(9),asof=now64(9))"
            ),
        },
        QueryExample {
            name: "stale-or-unknown-evidence-alert",
            query: format!(
                "SELECT * FROM {n}Status(resource='orders',asof=now64(9),max_age_seconds=1800) WHERE State!='observed' OR NOT InputReadComplete OR length(JSONExtractArrayRaw(ContextIssues))>0"
            ),
        },
    ];
    let window = "resource={resource:String},window_from={window_from:DateTime64(9, 'UTC')},window_until={window_until:DateTime64(9, 'UTC')}";
    for (label, function) in [
        ("answer-window", "Answers"),
        ("incident-window", "IncidentsDuring"),
        ("finding-window", "FindingsDuring"),
        ("warning-window", "WarningsDuring"),
        ("change-window", "ChangesDuring"),
        ("recorded-incident-alert-window", "RecordedIncidentAlertsDuring"),
        ("new-high-findings-alert-window", "NewHighFindingsDuring"),
        ("new-regressions-alert-window", "NewRegressionsDuring"),
        ("query-store-interval-window", "QueryStoreIntervalsDuring"),
        ("query-store-runtime-window", "QueryStoreRuntimeDuring"),
        ("query-store-wait-window", "QueryStoreWaitsDuring"),
    ] {
        examples.push(QueryExample { name: label, query: format!("SELECT * FROM {n}{function}({window})") });
    }
    examples.push(QueryExample {
        name: "evidence-availability-alert",
        query: format!("SELECT * FROM {n}StatusNow(resource={{resource:String}},max_age_seconds={{max_age_seconds:UInt32}}) WHERE State!='observed' OR NOT InputReadComplete OR length(JSONExtractArrayRaw(ContextIssues))>0"),
    });
    examples.push(QueryExample {
        name: "native-deadlock-window",
        query: format!("SELECT * FROM {n}DeadlocksDuring({window})"),
    });
    examples.push(QueryExample { name: "high-severity-findings", query: format!("SELECT * FROM {n}FindingsDuring({window}) WHERE Severity='high' AND Actionability IN ('needs-attention','optional-improvement') AND NOT Inactive") });
    examples.push(QueryExample {
        name: "published-collection-status",
        query: format!("SELECT * FROM {n}CollectionStatus(asof=now64(9,'UTC'),max_age_seconds=1800)"),
    });
    examples.push(QueryExample {
        name: "fleet-summary",
        query: format!(
            "SELECT * FROM {n}FleetSummary(from=now64(9,'UTC')-INTERVAL 24 HOUR,until=now64(9,'UTC'),asof=now64(9,'UTC'),max_age_seconds=1800)"
        ),
    });
    examples.push(query_store::executions(n));
    let script = format!("{};\n", commands.join(";\n\n"));
    let operator = operators::assets(&binding)?;
    Ok(QueryHelperAssets { binding, commands, script, examples, operator })
}
mod answers;
mod operators;
mod query_store;
pub(crate) mod ranked_cases;
#[cfg(test)]
mod tests;
