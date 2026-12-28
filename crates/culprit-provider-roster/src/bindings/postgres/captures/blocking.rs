//! Bind the selected original to the PostgreSQL closure and authenticate the full published frame.

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::backend_activity::{BLOCKING_SOURCE as SOURCE, BlockingRead};
use culprit_postgres_knowledge::facts::PostgresFact;
pub fn bind_postgres_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus), chain } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let result = read.receipt(focus.as_ref().clone(), chain);
    let frame = read.frame;
    let observation = SourceObservation::focused_blocking(
        frame.snapshot,
        Box::new(result),
        read.detail.map(|progress| PostgresFact::BlockingMaintenanceProgress(progress).into()),
    );
    culprit_core::adapter_capture::blocking_frame(
        request,
        frame.context,
        culprit_postgres_knowledge::ID,
        SOURCE,
        observation,
        frame.rows.into_iter().map(super::bind_locked_point),
    )
}
