use crate::row::NativeRow;

pub fn with_nullable_columns(row: &NativeRow) -> NativeRow {
    use crate::query_store::runtime_fields::{MetricFields, fields};
    use crate::row::Val;
    let mut values = row.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect::<Vec<_>>();
    for (field, _) in fields().iter().flat_map(MetricFields::columns) {
        if !values.iter().any(|(name, _)| name == &field) {
            values.push((field, Val::Null));
        }
    }
    NativeRow::of(&values.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}
