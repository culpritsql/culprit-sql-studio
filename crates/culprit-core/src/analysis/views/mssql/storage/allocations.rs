//! Bind snapshot space projections to the owner's pure allocation-evidence matcher.

use culprit_model::error_detail::CollectionStop;
use std::collections::BTreeMap;

use crate::SnapshotDraft as Snapshot;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::space::allocations::{AllocationEvidence as OwnerEvidence, ProjectedSpace};

pub(crate) struct AllocationEvidence;

impl AllocationEvidence {
    pub(crate) fn from_snapshot(snapshot: &Snapshot) -> Result<OwnerEvidence<'_>> {
        let mut spaces = BTreeMap::new();
        if let Some(read) = crate::facts::mssql::storage_read(snapshot) {
            if !read.is_valid() {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            for row in &read.observations {
                if let crate::ObservationBody::OperationalSpace(space) = &row.body {
                    spaces.insert((row.source.as_str(), row.key.as_str()), space);
                }
            }
        }
        OwnerEvidence::from_spaces(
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
    }
}
