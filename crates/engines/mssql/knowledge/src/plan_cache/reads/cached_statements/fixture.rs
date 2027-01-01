//! What a capture of the cache reads together with the columns of a statement.
use crate::row::{NativeRow, Val};

/// The row with the role that its database had in the same batch.
pub fn with_role(base: &NativeRow, writable: bool) -> NativeRow {
    assert!(base.columns().all(|(name, _)| name != "updateability"));
    NativeRow::new(
        base.columns().map(|(name, value)| (name, value.clone())).chain(std::iter::once((
            "updateability",
            Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()),
        ))),
    )
}
