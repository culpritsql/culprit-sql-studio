//! How long evidence takes until it can be read, and the gaps between two polls. Each example is one read-only query
//! that needs only the tables, so it can also look at a cluster where these helpers aren't installed.
use super::{query_store::Function, string};
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    query_helpers::{QueryExample, QueryHelperBinding, render_friendly_query},
    semantics::EligibilityScope,
};
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

const POLLS: &str = include_str!("../kql/freshness/polls.kql");

pub(super) fn examples(catalog: &SchemaCatalog, binding: &QueryHelperBinding) -> Result<Vec<QueryExample>> {
    let (contract, store) = (string(&binding.contract_id)?, string(&binding.recovery_store_id)?);
    let named = [("$CONTRACT", contract), ("$STORE", store)];
    let databases = render_friendly_query(include_str!("../kql/freshness/databases.kql"), &named)?;
    // Only what a reader would get counts as readable.
    let eligible = |stream| -> Result<String> {
        let scope = EligibilityScope::Namespace;
        let commands = [eligibility::published(catalog, scope), eligibility::eligible(catalog.get(stream)?, scope)];
        commands.iter().map(|command| Ok(Function::parse(command)?.inline())).collect()
    };
    let example = |name, template: &str, functions| -> Result<QueryExample> {
        let values = named.iter().cloned().chain([("$DATABASES", databases.clone()), ("$FUNCTIONS", functions)]);
        Ok(QueryExample { name, query: render_friendly_query(template, &values.collect::<Vec<_>>())? })
    };
    Ok(vec![
        example(
            "activity-freshness-standalone",
            include_str!("../kql/freshness/activity.kql"),
            eligible(TelemetryStream::ActivityObservations)?,
        )?,
        example(
            "incident-freshness-standalone",
            include_str!("../kql/freshness/incidents.kql"),
            eligible(TelemetryStream::DerivedIncidents)?,
        )?,
        example(
            "poll-gaps-standalone",
            &format!("{POLLS}{}", include_str!("../kql/freshness/gaps.kql")),
            String::new(),
        )?,
        example(
            "long-poll-gaps-standalone",
            &format!("{POLLS}{}", include_str!("../kql/freshness/long_gaps.kql")),
            String::new(),
        )?,
    ])
}
