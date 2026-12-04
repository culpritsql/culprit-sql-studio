use super::{projection::ScalarType, schema::Field};
#[cfg(test)]
pub(super) use culprit_core::telemetry::publication::source_stage;
pub(super) use culprit_core::telemetry::publication::{diagnostic_context, lineage};

pub(super) const CONTEXT_FIELD: Field =
    Field::optional("InvestigationContext", "/_culprit/investigation", ScalarType::JsonContainer);
