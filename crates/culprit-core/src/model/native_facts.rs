//! The facts of a snapshot and its tables that only its own engine has. Core sees every engine's package, so the choice
//! between them lives here; each engine owns the facts themselves.
use culprit_mssql::{catalog::projection::MssqlTableExt, snapshot_facts::MssqlSnapshotFacts};
use culprit_postgres_knowledge::timescale::HypertableStorage;
use culprit_yugabyte_knowledge::catalog_scan::DocdbTable;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
#[ts(export)]
pub enum NativeSnapshotFacts {
    Mssql(Box<MssqlSnapshotFacts>),
}

impl From<MssqlSnapshotFacts> for NativeSnapshotFacts {
    fn from(facts: MssqlSnapshotFacts) -> Self {
        Self::Mssql(Box::new(facts))
    }
}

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

impl From<MssqlTableExt> for NativeTableFacts {
    fn from(facts: MssqlTableExt) -> Self {
        Self::Mssql(Box::new(facts))
    }
}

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
