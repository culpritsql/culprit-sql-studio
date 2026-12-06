//! Discover the scheduler columns on the same held reader as their values.
use super::*;
use culprit_mssql_knowledge::resources::native_fields::NativeFieldLayout;
pub(super) async fn read<R: NativeRead>(reader: &mut R) -> Result<NativeFieldLayout> {
    crate::native_counter_fields::read(reader, NATIVE_OBJECT, MSSQL_SCHEDULER_FIELDS).await
}
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn all_columns() -> Vec<crate::value::Rec> {
    crate::native_counter_fields::all_columns(MSSQL_SCHEDULER_FIELDS)
}
