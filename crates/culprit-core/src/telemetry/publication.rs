//! Native interpretation for analytical publication. The evidence reader authenticates originals before calling these projections.
mod capture;
mod context;
mod decode;
mod investigations;
mod mssql;
mod prepared;
mod worker_contexts;

pub use capture::describe_capture;
pub(crate) use context::clickhouse::PublishedScope;
pub use context::observation;
pub use decode::decode_record;
pub use investigations::{lineage, source_stage};
#[doc(hidden)]
pub use mssql::page_target_contexts::project as project_page_target;
pub use mssql::{
    database_counter_contexts::restore as restore_database_counter,
    page_target_contexts::restore as restore_page_target,
};
pub use prepared::prepare;
