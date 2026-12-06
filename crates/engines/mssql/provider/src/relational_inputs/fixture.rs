//! Native result rows shared by the decoder and scripted cache reader.
use super::CachedStatementContext;
use crate::value::{Rec, Val};

pub(crate) fn binding_row(context: &CachedStatementContext) -> Rec {
    Rec::of(&[
        ("plan_handle", Val::Text(context.identity.plan_handle.clone())),
        ("sql_handle", Val::Text(context.identity.sql_handle.clone())),
    ])
}
