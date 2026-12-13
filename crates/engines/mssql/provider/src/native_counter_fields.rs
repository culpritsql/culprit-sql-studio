use crate::value::{Rec, Val};
use culprit_mssql_knowledge::resources::native_fields::MssqlNativeField as Field;
pub(crate) fn all_columns(fields: &[Field]) -> Vec<Rec> {
    fields.iter().map(|field| Rec::of(&[("name", Val::Text(field.name.into()))])).collect()
}
