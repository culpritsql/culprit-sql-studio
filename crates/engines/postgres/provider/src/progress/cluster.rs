//! CLUSTER / VACUUM FULL progress SQL and decoding live in Knowledge.
pub use culprit_postgres_knowledge::maintenance_progress::{
    CLUSTER_PROGRESS_SOURCE as SOURCE, cluster_progress_sql as sql, decode_cluster_progress as decode,
};
