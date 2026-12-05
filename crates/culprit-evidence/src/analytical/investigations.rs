use super::{projection::ScalarType, schema::Field};

pub(super) const CONTEXT_FIELD: Field =
    Field::optional("InvestigationContext", "/_culprit/investigation", ScalarType::JsonContainer);
