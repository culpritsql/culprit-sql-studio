//! Parameter compilation context and native variant relationships retain their original query/plan lifetimes.
use crate::plan_capture as mssql;
use crate::scan_workload::QueryStat;
use std::collections::HashMap;

use culprit_model::{Coverage, NativePlanIdentity, Result, message};

use crate::query_store::reads::definitions::{Definition, MAX_PLAN_BYTES};
use crate::query_store::reads::reader::Reader;
use crate::session::SqlServerSession;

/// Supplementary plans are bounded independently of the number of runtime rows in the selected workload.
const MAX_QUERIES: usize = 20;
const MAX_PLANS: usize = 60;

pub async fn attach<R: SqlServerSession>(
    reader: &mut Reader<R>,
    queries: &mut [QueryStat],
    plan_identities: &HashMap<String, NativePlanIdentity>,
    coverage: &mut Coverage,
) -> Result<()> {
    attach_primary_parameters(queries);
    attach_other_parameters(reader, queries, plan_identities, coverage).await
}

fn attach_primary_parameters(queries: &mut [QueryStat]) {
    for query in queries {
        let compiled = query.plan.as_ref().and_then(|plan| plan.facts().compiled_parameters.clone());
        if let Some(plan) = query.plans.iter_mut().find(|plan| query.plan_id.as_ref() == Some(&plan.id)) {
            plan.compiled = compiled;
        }
    }
}

async fn attach_other_parameters<R: SqlServerSession>(
    reader: &mut Reader<R>,
    queries: &mut [QueryStat],
    identities: &HashMap<String, NativePlanIdentity>,
    coverage: &mut Coverage,
) -> Result<()> {
    let others = queries.iter().filter(|query| query.plans.len() >= 2).map(|query| {
        let others =
            query.plans.iter().filter(|plan| plan.compiled.is_none() && query.plan_id.as_ref() != Some(&plan.id));
        others.map(|plan| plan.id.clone()).collect()
    });
    let (wanted, left) = within_limits(others.collect());
    if wanted.is_empty() {
        return Ok(());
    }
    let definitions = match reader.plan_definitions(&wanted, identities, MAX_PLAN_BYTES).await {
        Ok(definitions) => definitions,
        Err(error) if crate::session::stops_remaining_reads(&error) => return Err(error),
        Err(error) => {
            coverage.partly_failed(&crate::sources::QUERY_STORE, &error, crate::sources::QUERY_STORE.needs);
            return Ok(());
        }
    };
    if definitions.iter().any(|definition| !same_plan(definition, identities)) {
        return Err(reader.source_changed());
    }
    let compiled = definitions
        .into_iter()
        .filter_map(|definition| {
            let plan = mssql::parse(definition.payload.text()?).ok()?;
            Some((definition.id, plan.facts().compiled_parameters.clone()?))
        })
        .collect::<HashMap<_, _>>();
    for plan in queries.iter_mut().flat_map(|query| &mut query.plans) {
        if plan.compiled.is_none() {
            plan.compiled = compiled.get(&plan.id).cloned();
        }
    }
    if left > 0 {
        let note = message!(
            "provider.mssql.query_store.compiled_parameters.left_out",
            read = wanted.len(),
            left = left,
            n = left
        );
        coverage.note(crate::sources::QUERY_STORE.name, note);
    }
    Ok(())
}

/// The plans to read, of the queries that took the most time, and how many are left out.
fn within_limits(plans_by_query: Vec<Vec<String>>) -> (Vec<String>, usize) {
    let all: usize = plans_by_query.iter().map(Vec::len).sum();
    let wanted: Vec<_> = plans_by_query.into_iter().take(MAX_QUERIES).flatten().take(MAX_PLANS).collect();
    let left = all - wanted.len();
    (wanted, left)
}

fn same_plan(definition: &Definition, identities: &HashMap<String, NativePlanIdentity>) -> bool {
    identities.get(&definition.id).is_some_and(|identity| {
        definition.query.as_ref() == Some(&identity.query) && definition.plan.as_ref() == Some(identity)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_plans_of_further_queries_and_further_plans_are_counted() {
        let limits = |queries, plans| {
            let (wanted, left) = super::within_limits(vec![vec!["7".to_owned(); plans]; queries]);
            (wanted.len(), left)
        };
        assert_eq!(limits(20, 1), (20, 0));
        assert_eq!(limits(21, 1), (20, 1));
        assert_eq!(limits(1, 60), (60, 0));
        assert_eq!(limits(1, 61), (60, 1));
    }
}
