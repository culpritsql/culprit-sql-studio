//! Read a catalog row of SQL Server as the snapshot shows it, with its native part.
use crate::TableStat;
use culprit_mssql::catalog::tables::MssqlTableSnapshot;

impl TableStat {
    pub fn from_mssql_catalog(row: MssqlTableSnapshot) -> Option<Self> {
        row.into_table_stat().map(Self::from)
    }
}
