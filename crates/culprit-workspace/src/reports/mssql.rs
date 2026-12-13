//! Concrete report inputs bound to the workspace capture protocol.

pub(crate) type DatabasePropertiesReport = culprit_mssql_portable::reports::catalog::DatabasePropertiesReport<
    culprit_protocol::CollectionTarget,
    culprit_protocol::ObservationReadContext,
>;
pub(crate) type IndexedViewsReport =
    culprit_mssql_portable::reports::catalog::IndexedViewsReport<culprit_protocol::NativeReadContext>;
