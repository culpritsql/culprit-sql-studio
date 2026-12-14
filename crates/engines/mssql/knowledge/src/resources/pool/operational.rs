//! Validate the declared population once against the pool's current membership and native clock.
//! Instance counters keep their native scope. They are never a selected database allocation.
use super::MssqlPoolCurrentAuthority;
use crate::read_sources::resources::{FILE_LATENCY, TEMP_CAPACITY};
use crate::resources::sample::{ResourcePoint, ResourceSample};
use culprit_model::{ObservationBounds, StateSourceCoverage};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStop, DatasetFields, StateSnapshotDescription, captured_snapshot::population};

pub struct PoolPopulation<'a> {
    authority: &'a MssqlPoolCurrentAuthority,
    sources: &'a [StateSourceCoverage],
    bounds: ObservationBounds,
    membership_observed: bool,
}

impl MssqlPoolCurrentAuthority {
    pub fn operational_population<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
    ) -> Option<PoolPopulation<'a>> {
        let native = self.native.as_ref()?;
        if !self.matches_snapshot(snapshot) {
            return None;
        }
        Some(PoolPopulation {
            authority: self,
            sources: &snapshot.sources,
            bounds: ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?,
            membership_observed: native.before.observed().is_some(),
        })
    }
}

impl PoolPopulation<'_> {
    pub fn accepts(&self, row: &impl ResourceSample) -> bool {
        if !self.membership_observed || !row.is_valid() {
            return false;
        }
        let source = row.sample_identity().source.as_str();
        match row.resource_point() {
            Some(ResourcePoint::Counters(counters)) => self.authority.accepts_counter_set(source, counters),
            Some(ResourcePoint::Space(space)) if source == TEMP_CAPACITY.id => {
                self.authority.accepts_tempdb_capacity(space, &self.bounds)
            }
            Some(ResourcePoint::FileIo(file)) if source == FILE_LATENCY.id => self.authority.accepts_file_io(file),
            _ => false,
        }
    }

    pub fn accepts_read<'a, Row: ResourceSample + 'a>(
        &self,
        rows: impl IntoIterator<Item = &'a Row>,
        complete: bool,
    ) -> bool {
        let keys = rows.into_iter().map(|row| {
            if !self.accepts(row) {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            let sample = row.sample_identity();
            Ok((sample.source.as_str(), sample.key))
        });
        population::validate(self.sources, complete, keys, None).is_ok()
    }
}
