//! Parameterized read helpers above the shared eligibility templates. No native detector is implemented in SQL.
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    arrivals,
    query_helpers::{
        QueryExample, QueryHelperAssets, QueryHelperBinding, ended_lifecycles, lifecycles, listed,
        render_friendly_query, statuses_that_show_absence,
    },
    ranked_answers::{MOST_NEW_CASES, SHOWN_FIRST, WORST_FIRST},
    schema::control::PUBLICATIONS,
    semantics::EligibilityScope,
    source_rhythm::{self, LOCAL_SOURCES},
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::{TelemetryStream, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE};
/// A finding that an alert may tell, in the rows as they were published and as the views read them.
const IS_SERIOUS: &str = "Actionability IN ('needs-attention','optional-improvement') AND NOT Inactive AND InputReadComplete AND JSONExtractString(OutputCoverage,'findings','state')='evaluated'";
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
    let deadlocks = catalog.get(TelemetryStream::DeadlockEvents)?;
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
    let n = &binding.policy.name;
    let (contract, store) = (literal(&binding.contract_id), literal(&binding.recovery_store_id));
    let asof = "asof={asof:DateTime64(9, 'UTC')}";
    let arriving = format!("from={{from:DateTime64(9, 'UTC')}},until={{until:DateTime64(9, 'UTC')}},{asof}");
    let analyses = format!("{n}AnalysisReads({asof})");
    let local = LOCAL_SOURCES.map(literal).join(",");
    let derived = literal(DERIVED_DIAGNOSIS_SOURCE);
    let publications = |view: &str, ranges: &str| {
        let ranges = format!("ContractId={contract} AND RecoveryStoreId={store} AND {ranges}");
        eligibility::published_where(&catalog, &format!("{n}{view}"), &ranges, &history)
    };
    let rows = |stream, view: &str| -> Result<String> {
        Ok(eligibility::eligible_among(catalog.get(stream)?, &format!("{n}{view}"), &analyses))
    };
    let batches = |stream, view: &str| -> Result<String> {
        Ok(eligibility::complete_batches(catalog.get(stream)?, &format!("{n}{view}"), &analyses))
    };
    let newest = format!(
        "SourceName NOT IN ({local}) AND (ResourceId,LogicalSourceId,CollectedUntil) IN (SELECT ResourceId,LogicalSourceId,LastReadAt FROM {n}Sources({asof}))"
    );
    let mut values = vec![
        ("$ANALYSIS_READS", publications("AnalysisReads", &format!("SourceName={derived}"))),
        ("$NEWEST_READS", publications("NewestReads", &newest)),
        (
            "$ARRIVED_READS",
            publications("ArrivedReads", &format!("RangeId IN (SELECT RangeId FROM {n}NewPublications({arriving}))")),
        ),
        (
            "$ARRIVED_DEADLOCKS",
            eligibility::eligible_among(
                deadlocks,
                &format!("{n}ArrivedDeadlocks"),
                &format!("{n}ArrivedReads({arriving})"),
            ),
        ),
        ("$INCIDENT_ROWS", rows(TelemetryStream::DerivedIncidents, "IncidentRows")?),
        ("$FINDING_ROWS", rows(TelemetryStream::DerivedFindings, "FindingRows")?),
        ("$CHANGE_ROWS", rows(TelemetryStream::DerivedChanges, "ChangeRows")?),
        ("$INCIDENT_BATCHES", batches(TelemetryStream::DerivedIncidents, "IncidentBatches")?),
        ("$FINDING_BATCHES", batches(TelemetryStream::DerivedFindings, "FindingBatches")?),
        ("$CHANGE_BATCHES", batches(TelemetryStream::DerivedChanges, "ChangeBatches")?),
        ("$LOCAL_SOURCES", local.clone()),
        ("$ANALYSES", derived.clone()),
        ("$SCHEMA", literal(catalog.digest())),
        ("$N", n.clone()),
        ("$CONTRACT", contract.clone()),
        ("$STORE", store.clone()),
        ("$FROM", history.clone()),
        ("$HEADER_ANALYZER_MATCH", analyzer("JSONExtractRaw(Header,'analyzer')")),
        ("$ANALYZER_MATCH", analyzer("Analyzer")),
        ("$RULES", literal(&binding.policy.rules_version)),
        ("$SHOWN_FIRST", SHOWN_FIRST.into()),
        ("$WORST_FIRST", WORST_FIRST.into()),
        ("$MOST_NEW", MOST_NEW_CASES.to_string()),
        ("$PUBLICATIONS", PUBLICATIONS.into()),
        ("$IS_SERIOUS", IS_SERIOUS.into()),
        ("$REGRESSION_CHECKS", listed(&binding.policy.regression_checks, |check| Ok(literal(check)))?),
        ("$LIFECYCLES", lifecycles(|name| Ok(literal(name)))?),
        ("$ENDED", ended_lifecycles(|name| Ok(literal(name)))?),
        ("$CONCLUSIVE_IF_LIMITED", statuses_that_show_absence(true, |status| Ok(literal(status)))?),
        ("$CONCLUSIVE", statuses_that_show_absence(false, |status| Ok(literal(status)))?),
    ];
    values.extend(source_rhythm::numbers());
    values.extend(arrivals::numbers(|name| Ok(literal(name)))?);
    let text = render_friendly_query(include_str!("sql/friendly.sql"), &values)?;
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
                "SELECT * FROM {n}Status(resource='orders',asof=now64(9),max_age_seconds=1800) WHERE {}",
                operators::missing_data()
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
        query: format!("SELECT * FROM {n}StatusNow(resource={{resource:String}},max_age_seconds={{max_age_seconds:UInt32}}) WHERE {}", operators::missing_data()),
    });
    examples.push(QueryExample {
        name: "held-back-incidents",
        query: format!("SELECT * FROM {n}HeldBackIncidents(asof=now64(9,'UTC')) WHERE ConnectionAlias={{resource:String}} AND LastRecordedAt>=now64(9,'UTC')-INTERVAL {} HOUR", arrivals::NEWS_HOURS),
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
