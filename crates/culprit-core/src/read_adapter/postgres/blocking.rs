//! Bind the selected original to the PostgreSQL closure and authenticate the full published frame.

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::backend_activity::{BLOCKING_SOURCE as SOURCE, BlockingRead};
pub fn bind_postgres_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus), chain } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let result = read.receipt(focus.as_ref().clone(), chain.clone());
    let frame = read.frame;
    let observation = crate::facts::postgres::focused_blocking_with_maintenance_progress(
        frame.snapshot,
        Box::new(result),
        read.detail,
    );
    crate::read_adapter::blocking_frame(
        request,
        frame.context,
        culprit_postgres_knowledge::ID,
        SOURCE,
        observation,
        frame.rows.into_iter().map(crate::telemetry::family_activity::bind_locked_point),
    )
}
