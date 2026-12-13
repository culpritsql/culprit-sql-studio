//! Bind the native timeline and terminal-log wording to the measured workload comparison.
use culprit_model::changes::{CompareOptions, PeriodData};

pub type Changes = culprit_model::changes::Changes<crate::JobExecutionIdentity>;

pub fn compare_in(
    connection: &str,
    engine: culprit_model::ResolvedEngine,
    data: PeriodData,
    options: &CompareOptions,
) -> Changes {
    culprit_model::changes::compare_queries(
        connection,
        engine,
        crate::native_spec(engine).terminal_history_wording(),
        data,
        options,
    )
}

#[cfg(test)]
mod tests;
