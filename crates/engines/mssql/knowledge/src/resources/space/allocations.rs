//! Match projected space entries against their original exact SQL Server allocation observations.
use std::collections::BTreeMap;

use culprit_model::{Counter, Result, locate_error, resources::SpaceUsage, t};
use culprit_protocol::CollectionStop;

use super::{
    OperationalSpace, chart_bytes,
    read::{StorageEvidence, StorageRead, StorageRow},
};
use crate::pressure_checks::allocation::{AllocationBytes, AllocationMeasurement, AllocationReading};

/// An unlinked chart remains a chart. An attached origin requires the original quantities.
pub struct AllocationEvidence<'a> {
    chart: &'a SpaceUsage,
    exact: Option<AllocationBytes<Counter>>,
}

impl<'a> AllocationEvidence<'a> {
    pub fn from_read<Row: StorageEvidence>(
        read: Option<&'a StorageRead<Row>>,
        projected: impl IntoIterator<Item = &'a SpaceUsage>,
    ) -> Result<Vec<Self>> {
        let mut spaces = BTreeMap::new();
        if let Some(read) = read {
            if !read.is_valid() {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            for point in read.observations.iter().filter_map(StorageEvidence::storage_row) {
                if let StorageRow::OperationalSpace(space) = point.row {
                    spaces.insert((point.source, point.key), space);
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
            subject_key: culprit_model::shareable_stamped_name(&space.name, space.name_token.as_ref()),
            kind: space.kind,
            scope: space.scope,
            parts: space.parts.iter().map(|part| (part.name.clone(), part.bytes)).collect(),
            reading,
            reuse_wait: space.reuse_wait.clone(),
        }
    }
}

fn original_bytes(native: &OperationalSpace, chart: &SpaceUsage) -> Option<AllocationBytes<Counter>> {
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
    Some(AllocationBytes {
        total_bytes: native.total_bytes?,
        used_bytes: native.used_bytes?,
        limit_bytes: native.limit_bytes,
        growth_enabled: native.growth_enabled,
    })
}

/// Shared tempdb log points stay independent of data-file allocations, application SQL and transaction owners.
pub fn tempdb_log_free_bytes(space: &OperationalSpace) -> Option<Counter> {
    space.total_bytes?.get().checked_sub(space.used_bytes?.get()).map(Counter::new)
}

pub fn tempdb_log_explanation(space: &OperationalSpace) -> String {
    let investigation = match space.reuse_wait.as_deref() {
        Some("ACTIVE_TRANSACTION") => t!("view.storage.temp_log.active"),
        Some("CHECKPOINT") => t!("view.storage.temp_log.checkpoint"),
        Some("NOTHING") => t!("view.storage.temp_log.nothing"),
        _ => t!("view.storage.temp_log.other"),
    };
    [t!("view.storage.population.temp_log"), t!("view.storage.temp_log.limit"), investigation].join(" ")
}
