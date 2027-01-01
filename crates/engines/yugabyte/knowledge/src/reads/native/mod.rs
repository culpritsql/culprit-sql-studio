//! YSQL/DocDB source facts. Wire ownership and SQL catalog grammar are shared; storage and sampling semantics are native.
pub mod long_waits;
pub mod metadata;
pub mod node_work;
pub mod operational;
pub mod plans;
pub mod schema;
pub mod statements;
pub use crate::family::row_helpers::{flag_strict as flag, invalid, one, text};
use culprit_model::Result;
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::Row;
