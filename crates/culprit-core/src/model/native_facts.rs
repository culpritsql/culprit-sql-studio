//! The facts of a snapshot, its tables, indexes and statements that only its own engine has. Core sees every engine's
//! package, so the choice between them lives here; each engine owns the facts themselves.
use culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources;
use culprit_mssql::{
    catalog::{
        index_operations::contention::IndexContention,
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    query_store::compilation::CompileHistory,
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_postgres_knowledge::timescale::HypertableStorage;
use culprit_yugabyte_knowledge::{
    catalog_scan::{DocdbIndex, DocdbTable},
    statement_metrics::DocdbStatementMetrics,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The place of one engine's own facts in a union.
macro_rules! own_facts {
    ($engine:ident($facts:ty) in $union:ty) => {
        impl From<$facts> for $union {
            fn from(facts: $facts) -> Self {
                Self::$engine(Box::new(facts))
            }
        }
    };
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
#[ts(export)]
pub enum NativeSnapshotFacts {
    Mssql(Box<MssqlSnapshotFacts>),
}

own_facts!(Mssql(MssqlSnapshotFacts) in NativeSnapshotFacts);

/// Each engine checks that its facts describe the database this snapshot names.
pub(super) fn validate_native_facts(
    server: &culprit_model::ServerInfo,
    identity: Option<&culprit_model::DatabaseIdentity>,
    facts: Option<&NativeSnapshotFacts>,
) -> culprit_model::Result<()> {
    match facts {
        None => Ok(()),
        Some(NativeSnapshotFacts::Mssql(facts)) => facts.validate(server, identity),
    }
}

impl crate::SnapshotDraft {
    pub fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
        self.native.as_ref().map(|NativeSnapshotFacts::Mssql(facts)| &**facts)
    }

    /// Only a scan of SQL Server has these. Adding them here would put them on another engine's snapshot.
    pub fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts> {
        self.native.as_mut().map(|NativeSnapshotFacts::Mssql(facts)| &mut **facts)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
#[ts(export)]
pub enum NativeTableFacts {
    Mssql(Box<MssqlTableExt>),
    /// Only a TimescaleDB hypertable has any.
    Postgres(HypertableStorage),
    Yugabyte(DocdbTable),
}

own_facts!(Mssql(MssqlTableExt) in NativeTableFacts);

impl crate::TableStat {
    pub fn mssql(&self) -> Option<&MssqlTableExt> {
        match &self.native {
            Some(NativeTableFacts::Mssql(facts)) => Some(facts),
            _ => None,
        }
    }

    pub fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt> {
        match &mut self.native {
            Some(NativeTableFacts::Mssql(facts)) => Some(facts),
            _ => None,
        }
    }

    pub fn hypertable(&self) -> Option<&HypertableStorage> {
        match &self.native {
            Some(NativeTableFacts::Postgres(facts)) => Some(facts),
            _ => None,
        }
    }

    pub fn docdb(&self) -> Option<&DocdbTable> {
        match &self.native {
            Some(NativeTableFacts::Yugabyte(facts)) => Some(facts),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
#[ts(export)]
pub enum NativeIndexFacts {
    Mssql(Box<MssqlIndexExt>),
    Yugabyte(DocdbIndex),
}

own_facts!(Mssql(MssqlIndexExt) in NativeIndexFacts);

impl From<NativeIndexFacts> for Option<MssqlIndexExt> {
    fn from(facts: NativeIndexFacts) -> Self {
        if let NativeIndexFacts::Mssql(facts) = facts { Some(*facts) } else { None }
    }
}

impl From<IndexContention> for NativeIndexFacts {
    fn from(contention: IndexContention) -> Self {
        MssqlIndexExt { contention: Some(contention), ..Default::default() }.into()
    }
}

impl crate::IndexStat {
    pub fn mssql(&self) -> Option<&MssqlIndexExt> {
        match &self.native {
            Some(NativeIndexFacts::Mssql(facts)) => Some(facts),
            _ => None,
        }
    }

    pub fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
        match &mut self.native {
            Some(NativeIndexFacts::Mssql(facts)) => Some(facts),
            _ => None,
        }
    }

    /// Lock and latch waits on this index.
    pub fn contention(&self) -> Option<&IndexContention> {
        self.mssql()?.contention.as_ref()
    }

    pub fn contention_mut(&mut self) -> Option<&mut IndexContention> {
        self.mssql_mut()?.contention.as_mut()
    }

    pub fn docdb(&self) -> Option<&DocdbIndex> {
        match &self.native {
            Some(NativeIndexFacts::Yugabyte(facts)) => Some(facts),
            _ => None,
        }
    }

    pub fn docdb_mut(&mut self) -> Option<&mut DocdbIndex> {
        match &mut self.native {
            Some(NativeIndexFacts::Yugabyte(facts)) => Some(facts),
            _ => None,
        }
    }
}

/// What only one engine measures about a statement's runs.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
#[ts(export)]
pub enum NativeQueryCosts {
    Clickhouse(Box<ClickHouseQueryResources>),
    Mssql(CompileHistory),
    Yugabyte(DocdbStatementMetrics),
}

impl crate::QueryCosts {
    pub fn clickhouse(&self) -> Option<&ClickHouseQueryResources> {
        self.native.as_ref().and_then(NativeQueryCosts::clickhouse)
    }

    pub fn compile_history(&self) -> Option<&CompileHistory> {
        match &self.native {
            Some(NativeQueryCosts::Mssql(history)) => Some(history),
            _ => None,
        }
    }

    pub fn docdb(&self) -> Option<&DocdbStatementMetrics> {
        match &self.native {
            Some(NativeQueryCosts::Yugabyte(metrics)) => Some(metrics),
            _ => None,
        }
    }
}

impl NativeQueryCosts {
    pub fn clickhouse(&self) -> Option<&ClickHouseQueryResources> {
        match self {
            Self::Clickhouse(resources) => Some(resources),
            _ => None,
        }
    }
}
