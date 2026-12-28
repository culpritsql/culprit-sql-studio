//! Match projected space entries against their original exact SQL Server allocation observations.
use std::collections::BTreeMap;

use culprit_model::{Counter, Result, locate_error, resources::SpaceUsage, t};
use culprit_protocol::CollectionStop;

use super::{
    MssqlOperationalSpace, chart_bytes,
    read::{StoragePoint, StorageRead, StorageRow},
};
use crate::{
    pressure_checks::allocation::{AllocationBytes, AllocationMeasurement, AllocationReading},
    resources::files::{MssqlDatabaseFile, StorageFileSizeBasis},
};

/// An unlinked chart remains a chart. An attached origin requires the original quantities.
pub struct AllocationEvidence<'a> {
    chart: &'a SpaceUsage,
    exact: Option<AllocationBytes<Counter>>,
}

impl<'a> AllocationEvidence<'a> {
    pub fn from_read(
        read: Option<&'a StorageRead>,
        projected: impl IntoIterator<Item = &'a SpaceUsage>,
    ) -> Result<Vec<Self>> {
        let mut spaces = BTreeMap::new();
        if let Some(read) = read {
            if !read.is_valid() {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            for point in &read.observations {
                if let StoragePoint::OperationalSpace(space) = &point.body {
                    spaces.insert((point.source.as_str(), point.key.as_str()), space);
                }
            }
        }
        projected
            .into_iter()
            .map(|chart| {
                let exact = chart
                    .origin
                    .as_ref()
                    .map(|origin| {
                        spaces
                            .get(&(origin.source.as_str(), origin.key.as_str()))
                            .and_then(|native| original_bytes(native, chart))
                            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
                    })
                    .transpose()?;
                Ok(Self { chart, exact })
            })
            .collect()
    }

    pub fn reading(self) -> AllocationReading {
        let space = self.chart;
        let reading = match self.exact {
            Some(original) => AllocationMeasurement::Exact(original),
            None => AllocationMeasurement::Chart(AllocationBytes {
                total_bytes: space.total_bytes,
                used_bytes: space.used_bytes,
                limit_bytes: space.limit_bytes,
                growth_enabled: space.growth_enabled,
            }),
        };
        AllocationReading {
            origin: space.origin.clone(),
            name: space.name.clone(),
            subject_key: space.name.clone(),
            kind: space.kind,
            scope: space.scope,
            parts: space.parts.iter().map(|part| (part.name.clone(), part.bytes)).collect(),
            reading,
            reuse_wait: space.reuse_wait.clone(),
        }
    }
}

fn original_bytes(native: &MssqlOperationalSpace, chart: &SpaceUsage) -> Option<AllocationBytes<Counter>> {
    // Names may be localized or redacted. Only the original measurement order and values are authoritative.
    if native.kind != chart.kind
        || native.scope != chart.scope
        || chart_bytes(native.total_bytes) != Some(chart.total_bytes)
        || chart_bytes(native.used_bytes) != Some(chart.used_bytes)
        || chart_bytes(native.limit_bytes) != chart.limit_bytes
        || native.growth_enabled != chart.growth_enabled
        || native.reuse_wait != chart.reuse_wait
        || !native.measured_parts().map(|(_, bytes)| bytes).eq(chart.parts.iter().map(|part| part.bytes))
    {
        return None;
    }
    bytes_of_space(native)
}

fn bytes_of_space(space: &MssqlOperationalSpace) -> Option<AllocationBytes<Counter>> {
    Some(AllocationBytes {
        total_bytes: space.total_bytes?,
        used_bytes: space.used_bytes?,
        limit_bytes: space.limit_bytes,
        growth_enabled: space.growth_enabled,
    })
}

/// The size of a FILESTREAM container is what it holds, and that of a snapshot's file is what it may hold at most. Neither
/// has a share that is used.
fn bytes_of_file(file: &MssqlDatabaseFile) -> Option<AllocationBytes<Counter>> {
    if file.size_basis != StorageFileSizeBasis::Allocated {
        return None;
    }
    let bytes = |pages: u64| pages.checked_mul(file.page_size_bytes.into()).map(Counter::new);
    // -1 lets a file grow until the disk is full, and 0 lets it never grow.
    let limit = file.maximum_size_pages.parse::<u64>().ok();
    Some(AllocationBytes {
        total_bytes: bytes(file.size_pages.get())?,
        used_bytes: bytes(file.used_pages?.get())?,
        limit_bytes: limit.filter(|pages| *pages > 0).and_then(bytes),
        growth_enabled: Some(file.growth.get() > 0 && limit != Some(0)),
    })
}

/// How full the space of a row is: first of what it can grow to, then of what it has now. A share that nobody can know is
/// below every other one.
pub(super) fn fullness(row: StorageRow<'_>) -> (f64, f64) {
    const UNKNOWN: f64 = -1.0;
    let bytes = match row {
        StorageRow::DatabaseFile(file) => bytes_of_file(file),
        StorageRow::OperationalSpace(space) => bytes_of_space(space),
    };
    let Some(bytes) = bytes else { return (UNKNOWN, UNKNOWN) };
    let share = |used: f64, of: f64| if of > 0.0 && used <= of { used / of } else { UNKNOWN };
    let allocated = share(bytes.used_bytes.get() as f64, bytes.total_bytes.get() as f64);
    let room = AllocationMeasurement::Exact(bytes).of_room().map_or(UNKNOWN, |(used, room)| share(used, room));
    (room, allocated)
}

/// Shared tempdb log points stay independent of data-file allocations, application SQL and transaction owners.
pub fn tempdb_log_free_bytes(space: &MssqlOperationalSpace) -> Option<Counter> {
    space.total_bytes?.get().checked_sub(space.used_bytes?.get()).map(Counter::new)
}

pub fn tempdb_log_explanation(space: &MssqlOperationalSpace) -> String {
    let investigation = match space.reuse_wait.as_deref() {
        Some("ACTIVE_TRANSACTION") => t!("view.storage.temp_log.active"),
        Some("CHECKPOINT") => t!("view.storage.temp_log.checkpoint"),
        Some("NOTHING") => t!("view.storage.temp_log.nothing"),
        _ => t!("view.storage.temp_log.other"),
    };
    [t!("view.storage.population.temp_log"), t!("view.storage.temp_log.limit"), investigation].join(" ")
}

#[cfg(test)]
mod tests;
