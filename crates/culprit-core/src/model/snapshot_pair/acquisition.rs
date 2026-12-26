use culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;

use crate::{ResolvedSnapshot, SnapshotDraft};
use culprit_model::{Engine, ResolvedServer, Roster, error::Result, error_detail::CollectionStop};
use culprit_portable_roster::engine_ids;

use super::Snapshot;

mod clickhouse;
mod mssql;
mod mysql;
mod postgres;
mod yugabyte;

/// Settled provider input. Only the host opens it against the engine and roster chosen for the operation.
pub struct SnapshotAcquisition(Acquisition);

enum Acquisition {
    Checked(Box<Snapshot>),
    Postgres(Box<postgres::PostgresPending>),
    Yugabyte(Box<yugabyte::YugabytePending>),
    ClickHouse(Box<ClickHouseAcquisition>),
    Mysql(Box<culprit_mysql_knowledge::scan::MysqlAcquisition>),
}

/// An engine's adapter hands over a snapshot that is finished. It already holds facts of its own engine only.
impl From<Snapshot> for SnapshotAcquisition {
    fn from(snapshot: Snapshot) -> Self {
        Self(Acquisition::Checked(Box::new(snapshot)))
    }
}

impl SnapshotAcquisition {
    /// Seal an engine's assembled input at the driver boundary. Native facts must belong to its source.
    pub fn from_snapshot(draft: SnapshotDraft) -> Result<Self> {
        if draft.server.engine == engine_ids::CLICKHOUSE {
            return Err(CollectionStop::InvalidPage.error());
        }
        Snapshot::try_from(draft).map(Self::from)
    }

    pub fn from_clickhouse(input: ClickHouseAcquisition) -> Self {
        Self(Acquisition::ClickHouse(Box::new(input)))
    }

    /// Materialize the input for host enrichment after the driver has settled and the route was rechecked.
    pub fn compose(self, owner: Engine, roster: &Roster) -> Result<SnapshotDraft> {
        let base = match &self.0 {
            Acquisition::Checked(snapshot) => snapshot.base(),
            Acquisition::Postgres(input) => input.base(),
            Acquisition::Yugabyte(input) => input.base(),
            Acquisition::ClickHouse(input) => input.base(),
            Acquisition::Mysql(input) => input.base(),
        };
        let server = &base.fields().server;
        ResolvedServer::open(server, owner).map_err(|refused| refused.with_hint(server.engine.to_string()))?;
        let snapshot = match self.0 {
            Acquisition::Checked(snapshot) => *snapshot,
            Acquisition::Postgres(input) => input.compose()?,
            Acquisition::Yugabyte(input) => input.compose()?,
            Acquisition::ClickHouse(input) => Snapshot::try_from(*input)?,
            Acquisition::Mysql(input) => Snapshot::try_from(*input)?,
        };
        let draft = snapshot.into_draft()?;
        ResolvedSnapshot::open(&draft, roster, owner)?;
        Ok(draft)
    }
}

#[cfg(test)]
mod tests;
