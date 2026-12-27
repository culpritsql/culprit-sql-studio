use crate::plan_cache::runtime::CachedStatementContext;
use crate::row::{NativeRow, Val};

pub fn binding_row(context: &CachedStatementContext) -> NativeRow {
    NativeRow::of(&[
        ("plan_handle", Val::Text(context.identity.plan_handle.for_the_server().unwrap().into())),
        ("sql_handle", Val::Text(context.identity.sql_handle.for_the_server().unwrap().into())),
    ])
}
