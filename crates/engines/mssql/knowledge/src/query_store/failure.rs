use culprit_check_kit::incident_limit::Extent;
use culprit_model::{EngineId, NativeIdentity, NativeQueryIdentity, statement_metrics::RunEnd, time::canonical_time};
use culprit_mssql_portable::run_end::run_end;

use std::collections::BTreeMap;

use super::{RuntimeMeasurement, fragment::EXECUTION_POPULATION, identity::query_store_query_identity_is_complete};

pub struct QueryHistoryFailure<'a> {
    pub execution_type: u8,
    pub query: &'a NativeIdentity,
    pub plan: &'a NativeIdentity,
    pub cohort: &'a NativeIdentity,
}

impl QueryHistoryFailure<'_> {
    pub fn is_valid(&self) -> bool {
        run_end(self.execution_type) == Some(RunEnd::Failed)
            && query_store_query_identity_is_complete(&NativeQueryIdentity {
                query_id: self.query.id.clone(),
                qualifiers: self.query.qualifiers.clone(),
            })
            && self.plan.is_valid()
            && positive(&self.plan.id)
            && self.plan.qualifiers.get("initial_compile_at").is_some_and(|at| canonical_time(at).is_ok())
            && self.cohort.is_valid()
            && self.cohort.id == EXECUTION_POPULATION
            && !self.cohort.qualifiers.contains_key("plan_id")
            && self.cohort.qualifiers.get("execution_type") == Some(&self.execution_type.to_string())
    }

    pub fn matches_record(&self, native: &NativeIdentity) -> bool {
        let mut expected = self.cohort.qualifiers.clone();
        expected.insert("plan_id".into(), self.plan.id.clone());
        positive(&native.id) && native.qualifiers == expected
    }
}

/// Aborted or exceptional executions of one plan in one interval, without a claim about their current state.
pub fn from_runtime<'a>(
    engine: &EngineId,
    source: &str,
    row: &'a RuntimeMeasurement,
) -> Option<QueryHistoryFailure<'a>> {
    if engine != &crate::ID || source != crate::read_sources::query_store::QUERY_STORE.id || row.executions.get() == 0 {
        return None;
    }
    let native = &row.key.native;
    let failure = QueryHistoryFailure {
        execution_type: native.qualifiers.get("execution_type")?.parse().ok()?,
        query: &row.key.references.query.as_ref()?.native,
        plan: &row.key.references.plan.as_ref()?.native,
        cohort: row.key.cohort.as_ref()?,
    };
    (failure.is_valid() && failure.matches_record(native)).then_some(failure)
}

/// How often each query of one hour ran and failed.
///
/// Query Store splits the runs of a query by plan and by how they ended, but one trouble with one query is one incident.
/// So aborted and failed runs of all its plans count together, and the group with the most of them stands for them all.
#[derive(Default)]
pub struct FailedRuns<'a>(BTreeMap<&'a NativeIdentity, QueryRuns<'a>>);

#[derive(Default)]
struct QueryRuns<'a> {
    all: u64,
    failed: BTreeMap<(u8, &'a NativeIdentity, &'a NativeIdentity), u64>,
}

impl<'a> FailedRuns<'a> {
    pub fn of(engine: &EngineId, source: &str, rows: impl IntoIterator<Item = &'a RuntimeMeasurement>) -> Self {
        let mut queries: BTreeMap<_, QueryRuns<'a>> = BTreeMap::new();
        for row in rows {
            let Some(query) = &row.key.references.query else { continue };
            let runs = queries.entry(&query.native).or_default();
            runs.all = runs.all.saturating_add(row.executions.get());
            if let Some(failure) = from_runtime(engine, source, row) {
                let failed = runs.failed.entry(failure.group()).or_default();
                *failed = failed.saturating_add(row.executions.get());
            }
        }
        Self(queries)
    }

    /// All failed runs of the query, if the group of this row stands for them.
    pub fn extent(&self, engine: &EngineId, source: &str, row: &RuntimeMeasurement) -> Extent {
        let failure = from_runtime(engine, source, row);
        let Some((failure, runs)) = failure.and_then(|failure| self.0.get(failure.query).map(|runs| (failure, runs)))
        else {
            return Extent::default();
        };
        // Of two with as many failed runs the later one in the order wins, in every read of the same rows.
        let leading = runs.failed.iter().max_by_key(|(group, failed)| (**failed, **group));
        if leading.is_none_or(|(group, _)| *group != failure.group()) {
            return Extent::default();
        }
        Extent::failed(runs.failed.values().fold(0, |all, failed| all.saturating_add(*failed)), Some(runs.all))
    }
}

impl<'a> QueryHistoryFailure<'a> {
    fn group(&self) -> (u8, &'a NativeIdentity, &'a NativeIdentity) {
        (self.execution_type, self.plan, self.cohort)
    }
}

fn positive(value: &str) -> bool {
    value.parse::<u64>().is_ok_and(|number| number > 0 && number.to_string() == value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        query_store::{fragment::QueryStoreFragment, reads::fixture},
        read_sources::query_store::QUERY_STORE,
        row::{Val, replace},
    };
    use culprit_check_kit::incident_limit::{FailureLimit, IncidentLimit};
    use culprit_model::runtime_measurement::{NativeDefinitionReference, StatementReferences};
    use culprit_protocol::TelemetryStream;

    const REGULAR: i64 = 0;
    const ABORTED: i64 = 3;
    const FAILED: i64 = 4;

    /// The runs of one plan of one query that ended in the same way.
    fn runs(query: &str, plan: i64, ended: i64, count: i64) -> RuntimeMeasurement {
        let native = |id: &str, more: &[(&str, &str)]| {
            let compiled = [("initial_compile_at", "2020-01-01T06:00:00Z")];
            let qualifiers = more.iter().chain(&compiled).map(|(name, value)| (name.to_string(), value.to_string()));
            let native = NativeIdentity { id: id.into(), qualifiers: qualifiers.collect() };
            Some(NativeDefinitionReference { native, definition_id: None })
        };
        let of_query = [("context_settings_id", "5"), ("object_id", "0"), ("query_hash", "0123456789ABCDEF")];
        let references = StatementReferences { query: native(query, &of_query), plan: native(&plan.to_string(), &[]) };
        let row = replace(
            &fixture::runtime_row(1_000),
            &[("plan_id", Val::Int(plan)), ("execution_type", Val::Int(ended)), ("count_executions", Val::Int(count))],
        );
        match fixture::record(&row, TelemetryStream::QueryRuntime, references).unwrap() {
            QueryStoreFragment::QueryRuntime(row) => row,
            _ => unreachable!("a runtime row"),
        }
    }

    fn worth_an_incident(rows: &[RuntimeMeasurement]) -> Vec<usize> {
        let failed = FailedRuns::of(&crate::ID, QUERY_STORE.id, rows);
        let limit = IncidentLimit::Failures(FailureLimit::STATEMENT);
        let reached = |row| limit.is_reached_by(&failed.extent(&crate::ID, QUERY_STORE.id, row));
        rows.iter().enumerate().filter(|(_, row)| reached(row)).map(|(at, _)| at).collect()
    }

    #[test]
    fn a_few_aborted_runs_of_a_query_that_runs_all_day_are_no_incident() {
        assert!(worth_an_incident(&[runs("3", 4, ABORTED, 4)]).is_empty(), "four runs");
        assert!(worth_an_incident(&[runs("3", 4, REGULAR, 9_000), runs("3", 4, ABORTED, 40)]).is_empty());
        assert_eq!(worth_an_incident(&[runs("3", 4, REGULAR, 900), runs("3", 4, ABORTED, 40)]), [1]);
        let other = [runs("8", 4, REGULAR, 9_000), runs("3", 4, ABORTED, 5)];
        assert_eq!(worth_an_incident(&other), [1], "the runs of another query don't count");
    }

    #[test]
    fn all_plans_and_both_ways_to_fail_are_one_incident_of_the_query() {
        let rows = [runs("3", 4, ABORTED, 2), runs("3", 5, ABORTED, 3), runs("3", 5, FAILED, 1)];
        assert_eq!(worth_an_incident(&rows), [1], "the group with the most runs stands for all six");
        assert!(worth_an_incident(&rows[..1]).is_empty());
    }
}
