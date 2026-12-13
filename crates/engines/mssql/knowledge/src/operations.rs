//! Native measurements that retain exact SQL Server population, clock, and availability semantics.
pub mod reads;
use culprit_model::{SharedResourceKind, time::canonical_time};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub mod cdc;
pub mod change_capture;
pub mod change_feed;
pub mod compiler_receipts;
pub mod current;
pub mod full_text_populations;
pub mod persistent_versions;
pub mod queues;
pub mod storage;
pub mod table_memory;
pub mod task_incidents;
pub mod transactions;

fn qualified_local_database(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && context.database_writable.is_some()
        && matches!(&context.target, CollectionTarget::Database(database) if database.engine == crate::ID)
        && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if matches!(member.kind, SharedResourceKind::Instance | SharedResourceKind::Node))
}

fn same_time(first: &str, second: &str) -> bool {
    canonical_time(first).ok().zip(canonical_time(second).ok()).is_some_and(|(first, second)| first == second)
}

fn valid_counter(value: &str) -> bool {
    culprit_model::Counter::from_native_decimal(value).is_some()
}
