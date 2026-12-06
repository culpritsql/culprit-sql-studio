//! Supply admitted native allocations to the SQL Server capacity and log-reuse checks.

use std::collections::BTreeMap;

use crate::Finding;
use crate::analysis::evidence::{Observation, Requirement as Evidence};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{SnapshotBase, t};
use culprit_mssql::pressure_checks::allocation::{AllocationBytes, AllocationMeasurement, AllocationReading};
use culprit_mssql::pressure_checks::storage_capacity::StorageCapacityDiagnosis;
use culprit_mssql::resources::space::allocations::{AllocationEvidence, ProjectedSpace};

const ID: &str = "storage-capacity";

pub fn storage_capacity_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.storage_capacity.info.title"),
        category: Category::Configuration,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.storage_capacity.info.description"),
    })
}

check!(
    StorageCapacityCheck: storage_capacity_info,
    kit = run,
    evidence = &[Evidence::Observed(
        Observation::Spaces,
        &[
            crate::source_id::LOG_CAPACITY,
            crate::source_id::FILE_CAPACITY,
            crate::source_id::TEMP_CAPACITY,
        ],
    )],
);

fn admitted_allocations(snapshot: &crate::SnapshotDraft) -> Option<AllocationEvidence<'_>> {
    let mut spaces = BTreeMap::new();
    if let Some(read) = crate::facts::mssql::storage_read(snapshot) {
        if !read.is_valid() {
            return None;
        }
        for row in &read.observations {
            if let crate::ObservationBody::OperationalSpace(space) = &row.body {
                spaces.insert((row.source.as_str(), row.key.as_str()), space);
            }
        }
    }
    AllocationEvidence::from_spaces(
        spaces,
        snapshot.spaces().map(|space| ProjectedSpace {
            origin: space.origin.as_ref().map(|origin| (origin.source.as_str(), origin.key.as_str())),
            kind: space.kind,
            scope: space.scope,
            total_bytes: space.total_bytes,
            used_bytes: space.used_bytes,
            limit_bytes: space.limit_bytes,
            growth_enabled: space.growth_enabled,
            reuse_wait: space.reuse_wait.as_deref(),
        }),
    )
    .ok()
}

pub(crate) fn allocation_readings(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
) -> Contributed<Vec<AllocationReading>> {
    let snapshot = source.wire();
    let readings = admitted_allocations(snapshot)
        .map(|admitted| {
            snapshot
                .spaces()
                .filter_map(|space| {
                    let native = space
                        .origin
                        .as_ref()
                        .and_then(|origin| admitted.lookup(origin.source.as_str(), origin.key.as_str()));
                    let (reading, reuse_wait) = if let Some(native) = native {
                        (
                            AllocationMeasurement::Exact(AllocationBytes {
                                total_bytes: native.total_bytes.clone()?,
                                used_bytes: native.used_bytes.clone()?,
                                limit_bytes: native.limit_bytes.clone(),
                                growth_enabled: native.growth_enabled,
                            }),
                            native.reuse_wait.clone(),
                        )
                    } else {
                        (
                            AllocationMeasurement::Chart(AllocationBytes {
                                total_bytes: space.total_bytes,
                                used_bytes: space.used_bytes,
                                limit_bytes: space.limit_bytes,
                                growth_enabled: space.growth_enabled,
                            }),
                            space.reuse_wait.clone(),
                        )
                    };
                    Some(AllocationReading {
                        name: space.name.clone(),
                        subject_key: culprit_model::shareable_stamped_name(&space.name, space.name_token.as_ref()),
                        kind: space.kind,
                        scope: space.scope,
                        parts: space.parts.iter().map(|p| (p.name.clone(), p.bytes)).collect(),
                        reading,
                        reuse_wait,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Contributed::new(crate::analysis::portable::scan_origin(source, base), readings)
}

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> StorageCapacityDiagnosis {
    StorageCapacityDiagnosis::bind(allocation_readings(source, base))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests;
