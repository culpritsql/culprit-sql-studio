//! Acquire the bounded SQL Server catalog roster for a closed SQLOS population.
use crate::read::{NativeRead, Parameter, ReadError};
use crate::value::Rec;
#[cfg(any(test, feature = "native-test-support"))]
use crate::value::Val;
use culprit_model::Result;
use culprit_mssql_knowledge::resources::native_fields::{MssqlNativeField as Field, NativeFieldLayout};
pub(crate) async fn read<R: NativeRead>(
    reader: &mut R,
    object: &'static str,
    fields: &'static [Field],
) -> Result<NativeFieldLayout> {
    let names = fields.iter().map(|field| format!("N'{}'", field.name)).collect::<Vec<_>>().join(",");
    let query = format!(
        "SELECT /* culprit */ TOP (@P1) c.name FROM sys.all_columns c WHERE c.object_id=OBJECT_ID(N'{object}') AND c.name IN ({names}) ORDER BY c.name OPTION(MAXDOP 1)"
    );
    let rows = reader
        .query(&query, vec![Parameter::Integer((fields.len() + 1) as i64)], fields.len() + 1)
        .await
        .map_err(ReadError::into_error)?;
    NativeFieldLayout::from_catalog(object, fields, rows.into_iter().map(Rec::into_native))
}
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn all_columns(fields: &[Field]) -> Vec<Rec> {
    fields.iter().map(|field| Rec::of(&[("name", Val::Text(field.name.into()))])).collect()
}
