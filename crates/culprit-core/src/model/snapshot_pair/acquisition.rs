use culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;

use crate::{
    EngineId, EngineOwners, OwnerVisitor, QueryNative, ResolvedEngine, ResolvedServer, ResolvedSnapshot, Result,
    Roster, SnapshotDraft, SnapshotNative, WorkloadNative, engine_ids, telemetry::CollectionStop,
};

use super::Snapshot;

mod clickhouse;

/// Settled provider input. Only the host opens it against the engine and roster chosen for the operation.
pub struct SnapshotAcquisition(Acquisition);

enum Acquisition {
    Checked(Box<Snapshot>),
    ClickHouse(Box<ClickHouseAcquisition>),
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

    pub fn from_clickhouse(input: ClickHouseAcquisition) -> Self {
        Self(Acquisition::ClickHouse(Box::new(input)))
    }

    /// Materialize the input for host enrichment after the driver has settled and the route was rechecked.
    pub fn compose(self, owner: ResolvedEngine, roster: &Roster) -> Result<SnapshotDraft> {
        let snapshot = match self.0 {
            Acquisition::Checked(snapshot) => {
                ResolvedServer::open(&snapshot.base().fields().server, owner)?;
                *snapshot
            }
            Acquisition::ClickHouse(input) => {
                let (base, workload, observations) = input.into_parts();
                ResolvedServer::open(&base.fields().server, owner)?;
                clickhouse::assemble_scan(base, workload, observations)?
            }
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
            (pressure, plan_cache, tuning),
            ((escalations_before, compilations_before, contention_before), workload_properties, query_facts),
        ),
    };
    OwnerVisitor::walk(&claims, &mut |id| id == owner).map_err(|_| CollectionStop::InvalidPage.error())
}

#[derive(crate::EngineOwners)]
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
