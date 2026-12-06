//! Native recipes over shared snapshot delivery and PostgreSQL-wire ownership. No second scheduler or destination.
mod activity;
#[cfg(test)]
mod native_tests;
mod operational;
mod recipes;
use crate::native::{
    self,
    metadata::{self, Metadata},
    schema,
};
use culprit_core::read_adapter::{SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_pgwire_host::{Connector, NativeRead, ReadSession, catalog};
use culprit_read::ReadBatch;
use culprit_yugabyte_knowledge::paged_capture::PageRead as Recipe;
pub(crate) use recipes::{declarations, open as source};

fn snapshot_source(
    connector: Connector,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<dyn TelemetrySource>> {
    let native = crate::paged::PageReader::new(connector, recipe, &request.budget);
    let reader =
        culprit_core::read_adapter::BoundPagedReader::new(native, culprit_core::read_adapter::YugabytePageBinding);
    Ok(Box::new(SnapshotSource::new(reader, request)?))
}
