//! Read a catalog row of SQL Server as the snapshot shows it, with its native part.
use crate::{IndexStat, TableStat};
use culprit_mssql::catalog::tables::MssqlTableSnapshot;

use culprit_mssql::catalog::projection::{ProjectedIndex, ProjectedTable};

impl From<ProjectedTable> for TableStat {
    fn from(table: ProjectedTable) -> Self {
        Self { native: Some(table.native.into()), ..table.row.into() }
    }
}

impl TableStat {
    pub fn from_mssql_catalog(row: MssqlTableSnapshot) -> Option<Self> {
        row.into_table_stat().map(Self::from)
    }
}

impl From<ProjectedIndex> for IndexStat {
    fn from(index: ProjectedIndex) -> Self {
        Self { native: index.native.map(Into::into), ..index.row.into() }
    }
}
