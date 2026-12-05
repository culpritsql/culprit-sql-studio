//! Adapt the declared Query Store options to the Core settings wire.
use culprit_core::telemetry::SettingNature;
use culprit_mssql_knowledge::query_store::options::{self, OptionNature};

pub(crate) fn fields() -> impl Iterator<Item = (&'static str, SettingNature)> {
    options::fields().map(|(name, nature)| {
        let nature = match nature {
            OptionNature::Configuration => SettingNature::Configuration,
            OptionNature::State => SettingNature::State,
            OptionNature::Measurement => SettingNature::Measurement,
        };
        (name, nature)
    })
}

pub(super) fn query(context_columns: &str, execution_parameters: &str) -> String {
    options::query(
        context_columns,
        execution_parameters,
        super::layout::columns!(),
        crate::statement_origin::monitoring_batch,
    )
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
