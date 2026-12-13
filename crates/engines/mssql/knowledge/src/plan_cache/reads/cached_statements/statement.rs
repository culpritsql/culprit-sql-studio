//! Adapt the one pure UTF-16 statement slicer to the native payload.
use crate::plan_cache::runtime::CachedStatementContext;
use crate::query_store::reads::payload::Payload;

pub fn native_statement_from_prefix(context: &CachedStatementContext, prefix: Option<&str>) -> Payload {
    match crate::plan_capture::native_statement_from_prefix(context, prefix) {
        Ok(text) => Payload::Text(text),
        Err(reason) => Payload::Unavailable(reason),
    }
}
