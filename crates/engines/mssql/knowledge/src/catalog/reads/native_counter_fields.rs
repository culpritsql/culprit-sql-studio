//! Acquire the bounded SQL Server catalog roster for a closed SQLOS population.
use crate::resources::native_fields::{MssqlNativeField as Field, NativeFieldLayout};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
/// In no order: the names become a set, and a server without memory couldn't sort them.
pub(crate) fn inventory_sql(object: &'static str, fields: &'static [Field]) -> String {
    let names = fields.iter().map(|field| format!("N'{}'", field.name)).collect::<Vec<_>>().join(",");
    format!(
        "SELECT /* culprit */ TOP (@P1) c.name FROM sys.all_columns c WHERE c.object_id=OBJECT_ID(N'{object}') AND c.name IN ({names}) OPTION(MAXDOP 1)"
    )
}

pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    object: &'static str,
    fields: &'static [Field],
) -> Result<NativeFieldLayout> {
    let query = inventory_sql(object, fields);
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((fields.len() + 1) as i64)], fields.len() + 1)
        .await
        .map_err(ReadError::into_error)?;
    NativeFieldLayout::from_catalog(object, fields, rows.into_iter())
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
