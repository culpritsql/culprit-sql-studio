use culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;
use culprit_sqlite_knowledge::scan::SqliteAcquisition;

use crate::{QueryNative, ResolvedSnapshot, SnapshotDraft, SnapshotNative, WorkloadNative};
use culprit_model::{
    EngineId, EngineOwners, OwnerVisitor, ResolvedEngine, ResolvedServer, Roster, error::Result,
    error_detail::CollectionStop,
};
use culprit_portable_roster::engine_ids;

use super::Snapshot;

mod clickhouse;
mod mssql;
mod mysql;
mod postgres;
mod sqlite;
mod yugabyte;

/// Settled provider input. Only the host opens it against the engine and roster chosen for the operation.
pub struct SnapshotAcquisition(Acquisition);

enum Acquisition {
    Checked(Box<Snapshot>),
    Postgres(Box<postgres::PostgresPending>),
    Yugabyte(Box<yugabyte::YugabytePending>),
    ClickHouse(Box<ClickHouseAcquisition>),
    Mysql(Box<culprit_mysql_knowledge::scan::MysqlAcquisition>),
    Sqlite(Box<SqliteAcquisition>),
}

impl SnapshotAcquisition {
    /// Seal an engine's assembled input at the driver boundary. Native facts must belong to its source.
    pub fn from_snapshot(draft: SnapshotDraft) -> Result<Self> {
        if draft.server.engine == engine_ids::CLICKHOUSE {
            return Err(CollectionStop::InvalidPage.error());
        }
        let snapshot = Snapshot::try_from(draft)?;
        require_source_ownership(snapshot.native())?;
        Ok(Self(Acquisition::Checked(Box::new(snapshot))))
    }

    /// Seal a SQL Server scan built from its portable fields and settled native originals.
    pub fn from_mssql(snapshot: Snapshot) -> Result<Self> {
        if snapshot.native().owner != engine_ids::MSSQL {
            return Err(CollectionStop::InvalidPage.error());
        }
        require_source_ownership(snapshot.native())?;
        Ok(Self(Acquisition::Checked(Box::new(snapshot))))
    }

    pub fn from_clickhouse(input: ClickHouseAcquisition) -> Self {
        Self(Acquisition::ClickHouse(Box::new(input)))
    }

    pub fn from_sqlite(input: SqliteAcquisition) -> Self {
        Self(Acquisition::Sqlite(Box::new(input)))
    }

    /// Materialize the input for host enrichment after the driver has settled and the route was rechecked.
    pub fn compose(self, owner: ResolvedEngine, roster: &Roster) -> Result<SnapshotDraft> {
        let base = match &self.0 {
            Acquisition::Checked(snapshot) => snapshot.base(),
            Acquisition::Postgres(input) => input.base(),
            Acquisition::Yugabyte(input) => input.base(),
            Acquisition::ClickHouse(input) => input.base(),
            Acquisition::Mysql(input) => input.base(),
            Acquisition::Sqlite(input) => input.base(),
        };
        ResolvedServer::open(&base.fields().server, owner)?;
        let snapshot = match self.0 {
            Acquisition::Checked(snapshot) => *snapshot,
            Acquisition::Postgres(input) => input.compose()?,
            Acquisition::Yugabyte(input) => input.compose()?,
            Acquisition::ClickHouse(input) => Snapshot::try_from(*input)?,
            Acquisition::Mysql(input) => Snapshot::try_from(*input)?,
            Acquisition::Sqlite(input) => Snapshot::try_from(*input)?,
        };
        let draft = snapshot.into_draft()?;
        ResolvedSnapshot::open(&draft, roster, owner)?;
        Ok(draft)
    }
}

/// The native evidence belongs to the source. Attached plans are independently admitted by the host.
fn require_source_ownership(native: &SnapshotNative) -> Result<()> {
    let SnapshotNative {
        owner,
        observations,
        suspect_pages,
        native_workload_selector,
        population_properties,
        workload,
        tables,
        indexes,
        resource_measurements,
        wait_categories,
        pressure,
        plan_cache,
        tuning,
        escalations_before,
        compilations_before,
        contention_before,
        redaction_stamps,
    } = native;
    let WorkloadNative { population_properties: workload_properties, queries } = workload;
    let query_facts = queries
        .values()
        .map(|QueryNative { direct_plan: _, history_plan: _, costs, wait_categories, variant_page_server_reads }| {
            (costs, wait_categories, variant_page_server_reads)
        })
        .collect::<Vec<_>>();
    let claims = SourceNativeClaims {
        owner,
        facts: (
            (observations, suspect_pages, native_workload_selector, population_properties),
            (tables, indexes, resource_measurements, wait_categories),
            (pressure, plan_cache, tuning, redaction_stamps),
            ((escalations_before, compilations_before, contention_before), workload_properties, query_facts),
        ),
    };
    OwnerVisitor::walk(&claims, &mut |id| id == owner).map_err(|_| CollectionStop::InvalidPage.error())
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
struct SourceNativeClaims<'a, T: EngineOwners<EngineId>> {
    owner: &'a EngineId,
    facts: T,
}

impl<T: EngineOwners<EngineId>> SourceNativeClaims<'_, T> {
    fn admission_owner(&self) -> Option<EngineId> {
        Some(self.owner.clone())
    }
}

#[cfg(test)]
mod tests;
