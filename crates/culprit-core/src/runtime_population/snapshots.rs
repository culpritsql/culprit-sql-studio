//! One native acquisition can supply independent workloads without making the populations interchangeable.
#[cfg(test)]
export_bindings!(PopulationSnapshots,);

use crate::{Snapshot as CheckedSnapshot, SnapshotAcquisition, SnapshotDraft as Snapshot};
use culprit_model::NativeIdentity;
use culprit_model::workload::{MAX_RUNTIME_POPULATIONS, RuntimePopulationCatalog};
use culprit_model::{
    ResolvedEngine, Roster, ServerInfo, WorkloadKind,
    error::Result,
    error_detail::CollectionStop,
    identity::DatabaseIdentity,
    serialization::{JsonSizeError, json_size},
    snapshot_options::SnapshotOptions,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// One settled driver acquisition, possibly with several exact population results.
pub struct PopulationAcquisition {
    requested: SnapshotAcquisition,
    selected: Option<SelectedPopulations>,
}

struct SelectedPopulations {
    acquisitions: Vec<SnapshotAcquisition>,
    catalog: Option<RuntimePopulationCatalog>,
}

impl PopulationAcquisition {
    pub fn single(requested: SnapshotAcquisition) -> Self {
        Self { requested, selected: None }
    }

    pub fn with_populations(
        requested: SnapshotAcquisition,
        acquisitions: Vec<SnapshotAcquisition>,
        catalog: Option<RuntimePopulationCatalog>,
    ) -> Result<Self> {
        if acquisitions.len() > MAX_RUNTIME_POPULATIONS {
            return Err(invalid());
        }
        Ok(Self { requested, selected: Some(SelectedPopulations { acquisitions, catalog }) })
    }

    pub fn from_mssql_pairs(
        requested: CheckedSnapshot,
        populations: Vec<CheckedSnapshot>,
        catalog: Option<RuntimePopulationCatalog>,
        options: &SnapshotOptions,
        byte_limit: usize,
    ) -> Result<Self> {
        if populations.len() > MAX_RUNTIME_POPULATIONS {
            return Err(invalid());
        }
        let views = populations.iter().map(PopulationShape::paired).collect::<Result<Vec<_>>>()?;
        validate_populations(&PopulationShape::paired(&requested)?, &views, catalog.as_ref(), options)?;

        #[derive(Serialize)]
        struct PopulationWire<'a> {
            requested: &'a CheckedSnapshot,
            populations: &'a [CheckedSnapshot],
            catalog: &'a Option<RuntimePopulationCatalog>,
        }
        let batch = PopulationWire { requested: &requested, populations: &populations, catalog: &catalog };
        json_size(&batch, byte_limit).map_err(|error| match error {
            JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
            JsonSizeError::Serialization => culprit_mssql::row::invalid_data(),
        })?;
        let requested = SnapshotAcquisition::from_mssql(requested)?;
        let populations = populations.into_iter().map(SnapshotAcquisition::from_mssql).collect::<Result<_>>()?;
        Self::with_populations(requested, populations, catalog)
    }

    /// Admit each source before the host attaches other evidence or publishes any result.
    pub fn compose(
        self,
        owner: ResolvedEngine,
        roster: &Roster,
        options: &SnapshotOptions,
    ) -> Result<PopulationSnapshots> {
        let requested = self.requested.compose(owner, roster)?;
        let Some(selected) = self.selected else { return PopulationSnapshots::single(requested, options) };
        let populations = selected
            .acquisitions
            .into_iter()
            .map(|acquisition| acquisition.compose(owner, roster))
            .collect::<Result<_>>()?;
        let batch = PopulationSnapshots { requested, populations, catalog: selected.catalog };
        batch.validate(options)?;
        Ok(batch)
    }
}

impl TryFrom<PopulationSnapshots> for PopulationAcquisition {
    type Error = culprit_model::error::Error;

    fn try_from(batch: PopulationSnapshots) -> Result<Self> {
        if batch.populations.len() > MAX_RUNTIME_POPULATIONS {
            return Err(invalid());
        }
        let requested = SnapshotAcquisition::from_snapshot(batch.requested)?;
        let populations =
            batch.populations.into_iter().map(SnapshotAcquisition::from_snapshot).collect::<Result<_>>()?;
        Self::with_populations(requested, populations, batch.catalog)
    }
}

/// An exact requested snapshot and separately selected snapshots from the same native acquisition.
/// Providers acquire shared sources once; each returned snapshot remains an independently replayable pure input.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct PopulationSnapshots {
    pub requested: Snapshot,
    pub populations: Vec<Snapshot>,
    pub catalog: Option<RuntimePopulationCatalog>,
}

impl PopulationSnapshots {
    /// A provider without a population dimension performs its existing single native acquisition.
    fn single(mut snapshot: Snapshot, options: &SnapshotOptions) -> Result<Self> {
        snapshot.options.get_or_insert_with(|| options.clone());
        let catalog = snapshot
            .runtime_populations
            .clone()
            .or_else(|| snapshot.workload.as_ref().and_then(|workload| workload.population_catalog.clone()));
        snapshot.runtime_populations = catalog.clone();
        let populations = if options.workload_population.is_none()
            && let Some(population) = snapshot.workload.as_ref().and_then(|workload| workload.population.clone())
        {
            let mut selected = snapshot.clone();
            selected.options = Some(SnapshotOptions { workload_population: Some(population), ..options.clone() });
            vec![selected]
        } else {
            Vec::new()
        };
        let batch = Self { requested: snapshot, populations, catalog };
        batch.validate(options)?;
        Ok(batch)
    }

    /// Validate exact namespaces before any analysis or cache mutation. Missing workloads remain explicit failures;
    /// a different population or a malformed catalog must never replace the requested result.
    pub fn validate(&self, options: &SnapshotOptions) -> Result<()> {
        if self.populations.len() > MAX_RUNTIME_POPULATIONS {
            return Err(invalid());
        }
        let populations = self.populations.iter().map(PopulationShape::saved).collect::<Vec<_>>();
        validate_populations(&PopulationShape::saved(&self.requested), &populations, self.catalog.as_ref(), options)
    }
}

struct PopulationShape<'a> {
    identity: Option<&'a DatabaseIdentity>,
    taken_at: &'a str,
    options: Option<SnapshotOptions>,
    catalog: Option<&'a RuntimePopulationCatalog>,
    workload: Option<WorkloadShape<'a>>,
}

struct WorkloadShape<'a> {
    population: Option<&'a NativeIdentity>,
    catalog: Option<&'a RuntimePopulationCatalog>,
    kind: Option<WorkloadKind>,
    windowed: bool,
    start: Option<&'a str>,
    end: Option<&'a str>,
    hours: Option<f64>,
}

impl<'a> PopulationShape<'a> {
    fn saved(snapshot: &'a Snapshot) -> Self {
        Self {
            identity: checked_identity(&snapshot.server, snapshot.identity.as_ref()),
            taken_at: &snapshot.taken_at,
            options: snapshot.options.clone(),
            catalog: snapshot.runtime_populations.as_ref(),
            workload: snapshot.workload.as_ref().map(|workload| WorkloadShape {
                population: workload.population.as_ref(),
                catalog: workload.population_catalog.as_ref(),
                kind: workload.kind(),
                windowed: workload.windowed,
                start: workload.window_start.as_deref(),
                end: workload.window_end.as_deref(),
                hours: workload.window_hours,
            }),
        }
    }

    fn paired(snapshot: &'a CheckedSnapshot) -> Result<Self> {
        let base = snapshot.base().fields();
        Ok(Self {
            identity: checked_identity(&base.server, base.identity.as_ref()),
            taken_at: base.taken_at.as_str(),
            options: snapshot.recorded_options()?,
            catalog: base.runtime_populations.as_ref(),
            workload: base.workload.as_ref().map(|workload| WorkloadShape {
                population: workload.population.as_ref(),
                catalog: workload.population_catalog.as_ref(),
                kind: workload.kind(),
                windowed: workload.windowed,
                start: workload.window_start.as_deref(),
                end: workload.window_end.as_deref(),
                hours: workload.window_hours,
            }),
        })
    }

    fn window(&self) -> Option<(Option<&'a str>, Option<&'a str>, Option<f64>)> {
        self.workload.as_ref().filter(|workload| workload.windowed).map(|w| (w.start, w.end, w.hours))
    }
}

fn checked_identity<'a>(server: &ServerInfo, identity: Option<&'a DatabaseIdentity>) -> Option<&'a DatabaseIdentity> {
    identity.filter(|identity| identity.engine == server.engine && identity.database == server.database)
}

fn validate_populations(
    requested: &PopulationShape<'_>,
    populations: &[PopulationShape<'_>],
    catalog: Option<&RuntimePopulationCatalog>,
    options: &SnapshotOptions,
) -> Result<()> {
    if requested.options.as_ref() != Some(options)
        || catalog.is_some_and(|catalog| !catalog.is_valid())
        || requested.catalog != catalog
        || !workload_matches(requested.workload.as_ref(), options.workload_population.as_ref(), catalog)
    {
        return Err(invalid());
    }
    if options.workload_population.is_some() {
        return if populations.is_empty() { Ok(()) } else { Err(invalid()) };
    }
    let expected = catalog
        .iter()
        .flat_map(|catalog| &catalog.populations)
        .map(|population| &population.identity)
        .collect::<BTreeSet<_>>();
    let mut observed = BTreeSet::new();
    let mut native_window = requested.window();
    for snapshot in populations {
        let Some(population) = snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref())
        else {
            return Err(invalid());
        };
        let selected = SnapshotOptions { workload_population: Some(population.clone()), ..options.clone() };
        let same_database = snapshot
            .identity
            .zip(requested.identity)
            .is_some_and(|(selected, requested)| selected.comparison(requested).allows_comparison());
        if !expected.contains(population)
            || !observed.insert(population)
            || snapshot.options.as_ref() != Some(&selected)
            || !same_database
            || snapshot.taken_at != requested.taken_at
            || snapshot.catalog != catalog
            || !workload_matches(snapshot.workload.as_ref(), Some(population), catalog)
        {
            return Err(invalid());
        }
        if let Some(window) = snapshot.window() {
            if native_window.as_ref().is_some_and(|previous| previous != &window) {
                return Err(invalid());
            }
            native_window = Some(window);
        }
    }
    if observed != expected {
        return Err(invalid());
    }
    Ok(())
}

fn workload_matches(
    workload: Option<&WorkloadShape<'_>>,
    selected: Option<&NativeIdentity>,
    catalog: Option<&RuntimePopulationCatalog>,
) -> bool {
    if selected
        .is_some_and(|selected| !selected.is_valid() || catalog.is_some_and(|catalog| !catalog.contains(selected)))
    {
        return false;
    }
    let Some(workload) = workload else { return true };
    if workload.population.is_some_and(|population| !population.is_valid())
        || workload.catalog.is_some_and(|recorded| Some(recorded) != catalog)
        || catalog.is_some_and(|catalog| {
            workload.kind == Some(WorkloadKind::IntervalHistory)
                && !catalog.membership.matches_window(workload.start, workload.end)
        })
    {
        return false;
    }
    match selected {
        Some(selected) => {
            workload.population == Some(selected) && catalog.is_some_and(|catalog| catalog.contains(selected))
        }
        None if catalog.is_some_and(|catalog| catalog.requires_selection) => {
            // The implemented independent fallback owns cache totals, not a pooled history workload.
            workload.population.is_none()
                && workload.catalog.is_none()
                && workload.kind == Some(WorkloadKind::PlanCache)
        }
        None => {
            workload.population.is_none_or(|population| catalog.is_some_and(|catalog| catalog.contains(population)))
        }
    }
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
