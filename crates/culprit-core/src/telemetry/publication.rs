//! Native interpretation for analytical publication. The evidence reader authenticates originals before calling these projections.
mod columns;
mod context;
mod decode;
mod named_rows;
mod prepared;
mod revisions;

pub(crate) use columns::project_into;
pub use columns::project_record;
pub use context::observation;
pub use decode::decode_record;
pub use revisions::{
    PublishedInvestigation, PublishedLineage, PublishedQuestion, PublishedRevision, archived_revision, lineage,
    published, question,
};
