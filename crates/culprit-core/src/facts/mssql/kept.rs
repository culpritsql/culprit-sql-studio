//! What SQL Server alone knows about a scan, its tables, indexes and statements, by the names that Core's part of the
//! engine uses.
use crate::{IndexStat, NativeIndexFacts, QueryCosts, SnapshotDraft, TableStat};
use culprit_mssql::{
    catalog::{
        index_operations::contention::IndexContention,
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    query_store::compilation::CompileHistory,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::SuspectPagesRead,
};

impl SnapshotDraft {
    pub fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
        self.own()
    }

    /// Only a scan of SQL Server has these. Adding them here would put them on another engine's snapshot.
    pub fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts> {
        self.own_mut()
    }

    pub fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.mssql()?.suspect_pages.as_ref()
    }
}

impl TableStat {
    pub fn mssql(&self) -> Option<&MssqlTableExt> {
        self.own()
    }

    pub fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt> {
        self.own_mut()
    }
}

impl IndexStat {
    pub fn mssql(&self) -> Option<&MssqlIndexExt> {
        self.own()
    }

    pub fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
        self.own_mut()
    }

    /// Lock and latch waits on this index.
    pub fn contention(&self) -> Option<&IndexContention> {
        self.mssql()?.contention.as_ref()
    }

    pub fn contention_mut(&mut self) -> Option<&mut IndexContention> {
        self.mssql_mut()?.contention.as_mut()
    }
}

impl From<IndexContention> for NativeIndexFacts {
    fn from(contention: IndexContention) -> Self {
        MssqlIndexExt { contention: Some(contention), ..Default::default() }.into()
    }
}

impl QueryCosts {
    pub fn compile_history(&self) -> Option<&CompileHistory> {
        self.own()
    }
}
