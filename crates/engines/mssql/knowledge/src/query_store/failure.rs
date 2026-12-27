use culprit_model::{EngineId, NativeIdentity, NativeQueryIdentity, statement_metrics::RunEnd, time::canonical_time};
use culprit_mssql_portable::run_end::run_end;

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

fn positive(value: &str) -> bool {
    value.parse::<u64>().is_ok_and(|number| number > 0 && number.to_string() == value)
}
