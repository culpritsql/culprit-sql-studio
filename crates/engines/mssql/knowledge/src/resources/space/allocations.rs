//! Match projected space entries against their original exact SQL Server allocation observations.
use std::collections::BTreeMap;

use culprit_model::{Result, locate_error, resources::SpaceUsage, t};
use culprit_protocol::CollectionStop;

use super::{
    OperationalSpace, chart_bytes,
    read::{StorageEvidence, StorageRead, StorageRow},
};
use crate::pressure_checks::allocation::{AllocationBytes, AllocationMeasurement, AllocationReading};

/// An unlinked chart remains a chart. An attached origin requires the original quantities.
pub struct AllocationEvidence<'a> {
    chart: &'a SpaceUsage,
    exact: Option<AllocationBytes<&'a str>>,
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
            Some(original) => AllocationMeasurement::Exact(AllocationBytes {
                total_bytes: original.total_bytes.to_owned(),
                used_bytes: original.used_bytes.to_owned(),
                limit_bytes: original.limit_bytes.map(str::to_owned),
                growth_enabled: original.growth_enabled,
            }),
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

fn original_bytes<'a>(native: &'a OperationalSpace, chart: &SpaceUsage) -> Option<AllocationBytes<&'a str>> {
    // Names may be localized or redacted. Only the original measurement order and values are authoritative.
    if native.kind != chart.kind
        || native.scope != chart.scope
        || chart_bytes(native.total_bytes.as_deref()) != Some(chart.total_bytes)
        || chart_bytes(native.used_bytes.as_deref()) != Some(chart.used_bytes)
        || chart_bytes(native.limit_bytes.as_deref()) != chart.limit_bytes
        || native.growth_enabled != chart.growth_enabled
        || native.reuse_wait != chart.reuse_wait
        || !native.measured_parts().map(|(_, bytes)| bytes).eq(chart.parts.iter().map(|part| part.bytes))
    {
        return None;
    }
    Some(AllocationBytes {
        total_bytes: native.total_bytes.as_deref()?,
        used_bytes: native.used_bytes.as_deref()?,
        limit_bytes: native.limit_bytes.as_deref(),
        growth_enabled: native.growth_enabled,
    })
}

/// Shared tempdb log points stay independent of data-file allocations, application SQL and transaction owners.
pub fn tempdb_log_free_bytes(space: &OperationalSpace) -> Option<String> {
    let total = space.total_bytes.as_deref()?.parse::<u64>().ok()?;
    let used = space.used_bytes.as_deref()?.parse::<u64>().ok()?;
    total.checked_sub(used).map(|free| free.to_string())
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
