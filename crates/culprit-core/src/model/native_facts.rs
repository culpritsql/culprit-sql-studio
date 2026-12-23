//! The facts of a snapshot that only its own engine has. Core sees every engine's package, so the choice between them
//! lives here; each engine owns the facts themselves.
use culprit_mssql::snapshot_facts::MssqlSnapshotFacts;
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
