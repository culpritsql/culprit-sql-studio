//! Selected native Hyperscale topology. Logical labels and parent edges establish no compute/work owner.

pub use culprit_mssql::replication::hyperscale::{
    MSSQL_HYPERSCALE_REPLICAS_SOURCE, MssqlHyperscaleReplica, MssqlReplicationScope,
};

#[cfg(test)]
pub(in crate::telemetry) mod tests;
