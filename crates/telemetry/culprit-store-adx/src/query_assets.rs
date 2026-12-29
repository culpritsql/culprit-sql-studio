//! Offline namespace-bound helpers consume published Gold; no KQL detector or native current-state inference.
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    arrivals,
    query_helpers::{
        QueryExample, QueryHelperAssets, QueryHelperBinding, ended_lifecycles, lifecycles, listed,
        momentary_lifecycles, render_friendly_query,
    },
    ranked_answers::{JUDGED_LAST_FIRST, MOST_NEW_CASES, NEWEST_FIRST, SHOWN_FIRST, WORST_FIRST},
    schema::control::PUBLICATIONS,
    semantics::EligibilityScope,
    source_rhythm::{self, LOCAL_SOURCES},
};
use culprit_model::Result;
use culprit_protocol::{TelemetryStream, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE};
/// A finding that an alert may tell, in the rows as they were published and as the views read them.
const IS_SERIOUS: &str = "Actionability in (\"needs-attention\",\"optional-improvement\") and not(Inactive) and InputReadComplete and tostring(todynamic(OutputCoverage).findings.state) == \"evaluated\"";
/// Ranks the rows, and says beside each how many there are: its place from the start and from the end make up the total.
/// `toscalar(Rows | count)` would let Kusto work out all of the rows a second time.
pub(crate) fn ranked() -> String {
    format!("| order by {WORST_FIRST}\n| extend Rank=row_number()\n{WITH_TOTAL}")
}
/// The second half of [`ranked`], for rows that have a `Rank`.
pub(crate) const WITH_TOTAL: &str = "| order by Rank desc\n| extend Cases=Rank+row_number()-1";
pub(crate) fn string(value: &str) -> Result<String> {
    serde_json::to_string(value).map_err(|_| culprit_model::error_detail::DeliveryProblem::InvalidContract.error())
}
fn split(text: &str) -> impl Iterator<Item = String> {
    text.trim_end()
        .split("\n\n.create")
        .enumerate()
        .map(|(i, part)| if i == 0 { part.to_string() } else { format!(".create{part}") })
}
pub fn configured(binding: QueryHelperBinding) -> Result<QueryHelperAssets> {
    binding.validate()?;
    let catalog = SchemaCatalog::new()?;
    if binding.schema_digest != catalog.digest() {
        return Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error());
    }
    let mut commands = vec![eligibility::published(&catalog, EligibilityScope::Namespace)];
    let deadlocks = catalog.get(TelemetryStream::DeadlockEvents)?;
    commands.push(eligibility::eligible(deadlocks, EligibilityScope::Namespace));
    commands.push(eligibility::rows(deadlocks, EligibilityScope::Namespace, true));
    let is_configured = is_made_by(&binding.policy.rules())?;
    let n = &binding.policy.name;
    let (contract, store) = (string(&binding.contract_id)?, string(&binding.recovery_store_id)?);
    let history = format!("datetime({})", binding.policy.history_from);
    let local = LOCAL_SOURCES.map(string).into_iter().collect::<Result<Vec<_>>>()?.join(",");
    let derived = string(DERIVED_DIAGNOSIS_SOURCE)?;
    let archive = format!("ContractId == {contract} and RecoveryStoreId == {store}");
    let publications = |function: &str, chosen: &str| {
        eligibility::published_where(&catalog, &format!("{n}{function} {{"), &archive, chosen, &history)
    };
    let stored = format!("ContractId == {contract} and CollectedUntil >= {history} and CollectedUntil <= asof");
    let rows = |stream, function: &str| -> Result<String> {
        let command = eligibility::eligible_among(
            catalog.get(stream)?,
            &format!("{n}{function}(asof:datetime)"),
            &format!("{n}AnalysisReads(asof)"),
            &stored,
        );
        Ok(command.trim_end().into())
    };
    // A query that knows which ranges it needs reads only those. One that reads them all gets slower with each day,
    // though its answer doesn't grow.
    let named = "RangeId in ((Ranges | project RangeId))";
    let chosen = |stream, function: &str| -> Result<String> {
        let command = eligibility::eligible_among(
            catalog.get(stream)?,
            &format!("{n}{function}(Ranges:(RangeId:string),asof:datetime)"),
            &format!("{n}ChosenReads(Ranges,asof)"),
            &format!("{stored} and {named}"),
        );
        Ok(command.trim_end().into())
    };
    let chosen_reads = eligibility::published_where(
        &catalog,
        &format!("{n}ChosenReads(Ranges:(RangeId:string),asof:datetime) {{"),
        &format!("{archive} and {named}"),
        "true",
        &history,
    );
    let newest = format!(
        "SourceName !in ({local}) and RangeId in ({n}Reads(asof) | join kind=leftsemi ({n}Sources(asof) | project ResourceId,LogicalSourceId,IsRegular,ReadAt=LastReadAt) on ResourceId,LogicalSourceId,IsRegular,ReadAt | project RangeId)"
    );
    let analyses = Analyses {
        published: &format!("{n}AnalysisReads(asof)"),
        is_configured: &format!("{n}ConfiguredInterpretation(Analyzer,RulesVersion)"),
        stored: &stored,
    };
    let alert_analyses = Analyses { published: "AlertReads", ..analyses };
    let mut values = vec![
        ("$ANALYSIS_READS", publications("AnalysisReads(asof:datetime)", &format!("SourceName == {derived}"))),
        ("$NEWEST_READS", publications("NewestReads(asof:datetime)", &newest)),
        ("$CHOSEN_READS", chosen_reads),
        ("$CHOSEN_INCIDENTS", chosen(TelemetryStream::DerivedIncidents, "ChosenIncidents")?),
        ("$CHOSEN_FINDINGS", chosen(TelemetryStream::DerivedFindings, "ChosenFindings")?),
        ("$CHOSEN_CHANGES", chosen(TelemetryStream::DerivedChanges, "ChosenChanges")?),
        ("$CHOSEN_DEADLOCKS", chosen(TelemetryStream::DeadlockEvents, "ChosenDeadlocks")?),
        ("$FINDING_ROWS", rows(TelemetryStream::DerivedFindings, "FindingRows")?),
        ("$CHANGE_ROWS", rows(TelemetryStream::DerivedChanges, "ChangeRows")?),
        ("$LOCAL_SOURCES", local.clone()),
        ("$ANALYSES", derived.clone()),
        ("$SCHEMA", string(catalog.digest())?),
        ("$N", n.clone()),
        ("$CONTRACT", contract.clone()),
        ("$STORE", store.clone()),
        ("$FROM", history.clone()),
        ("$HEADER_ANALYZER_MATCH", is_analyzer("Header.analyzer", &binding.policy.analyzer)?),
        ("$IS_CONFIGURED", is_configured),
        ("$RULES", string(&binding.policy.rules_version)?),
        ("$SHOWN_FIRST", SHOWN_FIRST.into()),
        ("$RANKED", ranked()),
        ("$NEWEST_FIRST", NEWEST_FIRST.into()),
        ("$JUDGED_LAST_FIRST", JUDGED_LAST_FIRST.into()),
        ("$MOST_NEW", MOST_NEW_CASES.to_string()),
        ("$PUBLICATIONS", PUBLICATIONS.into()),
        ("$IS_SERIOUS", IS_SERIOUS.into()),
        ("$REGRESSION_CHECKS", listed(&binding.policy.regression_checks, string)?),
        ("$LIFECYCLES", lifecycles(string)?),
        ("$ENDED", ended_lifecycles(string)?),
        ("$MOMENTARY", momentary_lifecycles(string)?),
        ("$JUDGED_READS", analyses.text()?),
        ("$ALERT_JUDGED_READS", alert_analyses.text()?),
        ("$OVERRULED_FINDINGS", analyses.overruled_findings()?),
    ];
    values.extend(source_rhythm::numbers());
    values.extend(arrivals::numbers(string)?);
    let text = render_friendly_query(include_str!("kql/friendly.kql"), &values)?;
    commands.extend(split(&text));
    commands.extend(query_store::commands(&catalog, &binding)?);
    commands.extend(answers::commands(&catalog, &binding)?);
    let name = &binding.policy.name;
    let mut examples = vec![
        QueryExample { name: "resources", query: format!("{name}Resources(now())") },
        QueryExample { name: "status", query: format!("{name}Status(\"orders\",now(),30m)") },
        QueryExample { name: "answers", query: format!("{name}Answers(\"orders\",ago(1d),now())") },
        QueryExample { name: "incidents", query: format!("{name}Incidents(\"orders\",ago(1h),now(),now())") },
        QueryExample { name: "history", query: format!("{name}IncidentHistory(\"orders\",ago(1d),now(),now())") },
        QueryExample { name: "findings", query: format!("{name}Findings(\"orders\",ago(1h),now(),now())") },
        QueryExample {
            name: "finding-history",
            query: format!("{name}FindingHistory(\"orders\",ago(1d),now(),now())"),
        },
        QueryExample { name: "changes", query: format!("{name}Changes(\"orders\",ago(1h),now(),now())") },
        QueryExample {
            name: "new-recorded-incident-alert",
            query: format!("{name}NewIncidents(\"orders\",ago(5m),now(),now())"),
        },
        QueryExample {
            name: "stale-or-unknown-evidence-alert",
            query: format!("{name}Status(\"orders\",now(),30m) | where {}", operators::missing_data()),
        },
    ];
    let window = "declare query_parameters(resource:string,window_from:datetime,window_until:datetime);\n";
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
        examples.push(QueryExample {
            name: label,
            query: format!("{window}{name}{function}(resource,window_from,window_until)"),
        });
    }
    examples.push(QueryExample {
        name: "evidence-availability-alert",
        query: format!(
            "declare query_parameters(resource:string,max_age:timespan);\n{name}StatusNow(resource,max_age) | where {}",
            operators::missing_data()
        ),
    });
    examples.push(QueryExample {
        name: "held-back-incidents",
        query: format!(
            "declare query_parameters(resource:string);\n{name}HeldBackIncidents(ago({}h),now()) | where ConnectionAlias == resource",
            arrivals::NEWS_HOURS
        ),
    });
    examples.push(QueryExample {
        name: "native-deadlock-window",
        query: format!("{window}{name}DeadlocksDuring(resource,window_from,window_until)"),
    });
    examples.push(QueryExample { name: "high-severity-findings", query: format!("{window}{name}FindingsDuring(resource,window_from,window_until) | where Severity == \"high\" and Actionability in (\"needs-attention\",\"optional-improvement\") and not(Inactive)") });
    examples.push(QueryExample {
        name: "published-collection-status",
        query: format!("{name}CollectionStatus(now(),30m)"),
    });
    examples
        .push(QueryExample { name: "fleet-summary", query: format!("{name}FleetSummary(ago(24h),now(),now(),30m)") });
    examples.push(query_store::executions(name));
    examples.extend(query_store::standalone(&catalog, name, &commands)?);
    examples.extend(freshness::examples(&catalog, &binding)?);
    // A range is published only when all of its tables have arrived, so one that is left out keeps the old delay.
    #[cfg(feature = "write")]
    examples.push(QueryExample {
        name: "opt-in-adx-queued-batching",
        query: include_str!("kql/operator_batching_opt_in.kql")
            .replace("$TABLES", &catalog.tables().map(|schema| schema.table()).collect::<Vec<_>>().join(",")),
    });
    let script = format!(".execute database script with (ContinueOnErrors=false) <|\n{}\n", commands.join("\n\n"));
    let operator = operators::assets(&binding)?;
    Ok(QueryHelperAssets { binding, commands, script, examples, operator })
}
mod answers;
mod freshness;
mod operators;
mod query_store;
pub(crate) mod ranked_cases;
use ranked_cases::{Analyses, is_analyzer, is_made_by};
#[cfg(test)]
mod tests;
