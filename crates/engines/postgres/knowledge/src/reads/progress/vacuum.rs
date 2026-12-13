//! VACUUM progress SQL and decoding live in Knowledge.
pub use crate::maintenance_progress::{
    VACUUM_PROGRESS_SOURCE as SOURCE, decode_vacuum_progress as decode, vacuum_progress_sql as sql,
};
