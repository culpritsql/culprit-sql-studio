//! Portable plan facts used by Core's capture and report adapters.

pub use culprit_model::plan::facts::{
    ExecutionProtection, MAX_PARAMETER_NAME_UTF16, MAX_PARAMETER_TYPE_BYTES, MAX_PLAN_PARAMETER_USES,
    MAX_PLAN_PARAMETERS, MAX_PLAN_SCAN_THREADS, PlanAccessRows, PlanAutomaticIndex, PlanChangedColumn, PlanConversion,
    PlanConversionIssue, PlanExecutionMode, PlanFacts, PlanIndexColumns, PlanIndexSpool, PlanMemoryGrantFeedback,
    PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState, PlanNodeFacts, PlanParameter, PlanParameterComparison,
    PlanParameterContext, PlanParameterIssue, PlanParameterUse, PlanParameterUseKind, PlanParameterValueState,
    PlanParentRelationship, PlanSampleSource, PlanScanCompletion, PlanScanThread, PlanTemporaryTableUse,
    RelationalInput, RelationalInputKind, RelationalInputProvenance, count, fraction, nonnegative,
    parallel_distribution_for, parameter_name_is_valid, parameter_type_is_valid, percentage, redact_parameter_context,
    spill_pages, thread_count, whole,
};

#[cfg(test)]
mod native_admission_tests;

#[cfg(test)]
mod legacy_owner_tests;
