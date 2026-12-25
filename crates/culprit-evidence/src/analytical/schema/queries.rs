//! Query measurements expose native identity, optional definitions and explicitly unit-bearing metrics.
use super::*;

mod measurements;

columns! {
    StatementIdentity {
        native_row_id => "NativeRowId": required String,
        native_dimensions => "NativeDimensions": required JsonContainer,
        native_cohort => "NativeCohort": optional JsonContainer,
        native_references => "NativeReferences": required JsonContainer,
        query_definition_id => "QueryDefinitionId": optional String,
        plan_definition_id => "PlanDefinitionId": optional String,
    }
}

columns! {
    Runtime {
        executions => "Executions": required ExactCounter,
        metrics => "Metrics": required JsonContainer,
        page_server_reads => "PageServerReads": optional JsonContainer,
        is_forced => "IsForced": optional Bool,
        first_execution_at => "FirstExecutionAt": optional Timestamp,
        last_execution_at => "LastExecutionAt": optional Timestamp,
    }
}

columns! {
    Waits {
        wait_category => "WaitCategory": required String,
        time_unit => "TimeUnit": required String,
        total_wait => "TotalWait": optional JsonContainer,
        average_wait => "AverageWait": optional Real,
        minimum_wait => "MinimumWait": optional JsonContainer,
        maximum_wait => "MaximumWait": optional JsonContainer,
        last_wait => "LastWait": optional JsonContainer,
        wait_standard_deviation => "WaitStandardDeviation": optional Real,
        wait_category_description => "WaitCategoryDescription": optional String,
        execution_outcome_description => "ExecutionOutcomeDescription": optional String,
    }
}

pub fn runtime(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new(
        "CulpritQueryRuntimeV1",
        common.iter().chain(StatementIdentity::FIELDS).chain(Runtime::FIELDS).copied(),
    )
}
pub fn waits(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new(
        "CulpritQueryWaitsV1",
        common.iter().chain(StatementIdentity::FIELDS).chain(Waits::FIELDS).copied(),
    )
}
