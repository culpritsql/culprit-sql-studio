//! ANALYZE progress SQL and decoding live in Knowledge.
pub use crate::maintenance_progress::{
    ANALYZE_PROGRESS_SOURCE as SOURCE, analyze_progress_sql as sql, decode_analyze_progress as decode,
};
