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

/// Whether one read of one database recorded this, as [`crate::local_source::Context::database_read`] writes it.
pub(crate) fn is_of_one_database(context: &NativeReadContext) -> bool {
    context.names_its_database()
        && matches!(&context.target, CollectionTarget::Database(database) if database.engine == crate::ID)
        && match &context.partition {
            SourcePartition::Target => context.database_writable == Some(true),
            SourcePartition::InstanceLocal { member, .. } => {
                context.database_writable.is_some()
                    && member.as_ref().is_some_and(|member| {
                        matches!(member.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                    })
            }
        }
}

fn same_time(first: &str, second: &str) -> bool {
    canonical_time(first).ok().zip(canonical_time(second).ok()).is_some_and(|(first, second)| first == second)
}
