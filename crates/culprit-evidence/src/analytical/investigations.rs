use super::{projection::ScalarType, schema::Field};
pub(super) use culprit_core::telemetry::publication::lineage;
#[cfg(test)]
pub(super) use culprit_core::telemetry::publication::source_stage;

pub(super) const CONTEXT_FIELD: Field =
    Field::optional("InvestigationContext", "/_culprit/investigation", ScalarType::JsonContainer);
