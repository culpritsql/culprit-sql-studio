//! Progress selection SQL and actor decoders live in Knowledge.
pub(super) use culprit_postgres_knowledge::maintenance_progress::{
    decode_selected_actor as actor, selected_sql as sql,
};
