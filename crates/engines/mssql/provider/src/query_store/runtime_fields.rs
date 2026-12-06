#[cfg(test)]
use crate::value::Rec;
pub(crate) use culprit_mssql_knowledge::query_store::runtime_fields::columns;
#[cfg(test)]
pub(crate) fn with_nullable_columns(row: &Rec) -> Rec {
    use crate::value::Val;
    use culprit_mssql_knowledge::query_store::runtime_fields::{MetricFields, fields};
    let mut values = row.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect::<Vec<_>>();
    for (field, _) in fields().iter().flat_map(MetricFields::columns) {
        if !values.iter().any(|(name, _)| name == &field) {
            values.push((field, Val::Null));
        }
    }
    Rec::of(&values.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}
#[cfg(test)]
mod tests;
