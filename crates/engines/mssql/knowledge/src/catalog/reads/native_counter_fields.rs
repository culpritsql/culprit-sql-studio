//! Acquire the bounded SQL Server catalog roster for a closed SQLOS population.
use crate::resources::native_fields::{MssqlNativeField as Field, NativeFieldLayout};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    object: &'static str,
    fields: &'static [Field],
) -> Result<NativeFieldLayout> {
    let names = fields.iter().map(|field| format!("N'{}'", field.name)).collect::<Vec<_>>().join(",");
    let query = format!(
        "SELECT /* culprit */ TOP (@P1) c.name FROM sys.all_columns c WHERE c.object_id=OBJECT_ID(N'{object}') AND c.name IN ({names}) ORDER BY c.name OPTION(MAXDOP 1)"
    );
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((fields.len() + 1) as i64)], fields.len() + 1)
        .await
        .map_err(ReadError::into_error)?;
    NativeFieldLayout::from_catalog(object, fields, rows.into_iter())
}
