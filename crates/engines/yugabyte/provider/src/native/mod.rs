//! YSQL/DocDB source facts. Wire ownership and SQL catalog grammar are shared; storage and sampling semantics are native.
pub(crate) mod metadata;
pub(crate) mod operational;
pub(crate) mod plans;
pub(crate) mod schema;
pub(crate) mod statements;
use culprit_model::Result;
use culprit_pgwire::rows::Row;
use culprit_pgwire_host::QueryRead;
pub(crate) use culprit_yugabyte_knowledge::family::row_helpers::{flag_strict as flag, invalid, one, text};
