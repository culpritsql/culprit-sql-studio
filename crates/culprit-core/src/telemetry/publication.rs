//! Native interpretation for analytical publication. The evidence reader authenticates originals before calling these projections.
mod columns;
mod context;
mod decode;
mod investigations;
mod prepared;

/// Only owner-curated coverage crosses a selected-read binding. The union is transparent
/// because each native public context already carries its own wire discriminator.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum SelectedContext<'a> {
    Mssql(culprit_mssql::publication::LocalPoint<'a, super::SnapshotDataset>),
}

pub(crate) use columns::project_into;
pub use columns::project_record;
pub use context::observation;
pub use decode::decode_record;
pub use investigations::{lineage, source_stage};
