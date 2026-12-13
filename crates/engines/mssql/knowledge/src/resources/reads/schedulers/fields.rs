//! Discover the scheduler columns on the same held reader as their values.
use super::*;
use crate::resources::native_fields::NativeFieldLayout;
pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<NativeFieldLayout> {
    crate::catalog::reads::native_counter_fields::read(reader, NATIVE_OBJECT, MSSQL_SCHEDULER_FIELDS).await
}
