//! Validate the declared population once against the pool's current membership and native clock.
//! Instance counters keep their native scope. They are never a selected database allocation.
use super::{MssqlPoolCurrentAuthority, lent_authority};
use crate::facts::snapshot::FactIn;
use crate::read_sources::resources::{FILE_LATENCY, TEMP_CAPACITY};
use crate::resources::sample::{ResourcePoint, ResourceSample};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionStop, DatasetFields, StateSnapshotDescription,
    captured_snapshot::population,
    own_rows::HostRow,
    saved_report::{OwnRead, ReadRow},
};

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
        row.is_valid() && self.accepts_point(row.sample_identity().source.as_str(), row.resource_point())
    }

    fn accepts_point(&self, source: &str, point: Option<ResourcePoint<'_>>) -> bool {
        if !self.membership_observed {
            return false;
        }
        match point {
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

/// The pool that a capture asked about, if it asked about one. A row that is no number of this pool refuses the capture.
/// The host has checked each row by itself.
pub fn lent_pool<'a, Row: HostRow>(read: &OwnRead<'a, FactIn<Row>>) -> Result<Option<&'a MssqlPoolCurrentAuthority>> {
    let Some(pool) = lent_authority(read)? else { return Ok(None) };
    let header = read.header();
    let holds_every_row =
        |population: PoolPopulation<'_>| read.rows.iter().all(|row| accepts_lent::<Row>(&population, row));
    if pool.native.is_some() && !pool.operational_population(&header).is_some_and(holds_every_row) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(pool))
}

fn accepts_lent<Row: HostRow>(population: &PoolPopulation<'_>, row: &ReadRow<'_, FactIn<Row>>) -> bool {
    population.accepts_point(row.sample.source.as_str(), ResourcePoint::lent::<Row>(row))
}
