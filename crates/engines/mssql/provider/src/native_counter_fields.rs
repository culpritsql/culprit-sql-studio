pub(crate) use culprit_mssql_knowledge::catalog::reads::native_counter_fields::read;

#[cfg(any(test, feature = "native-test-support"))]
use crate::value::{Rec, Val};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mssql_knowledge::resources::native_fields::MssqlNativeField as Field;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn all_columns(fields: &[Field]) -> Vec<Rec> {
    fields.iter().map(|field| Rec::of(&[("name", Val::Text(field.name.into()))])).collect()
}
