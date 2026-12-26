//! A statement of a batch, by the names that a row about its request and the plan cache have for it.
use crate::{plan_cache::runtime::CachedStatementLocator, request_work::mssql_request_statement_identity};
use culprit_model::NativeIdentity;
use culprit_mssql_portable::Handle;

/// SQL Server's own handles are as long.
fn digits(byte: &str) -> String {
    byte.repeat(64)
}

/// The statement of database 7 that begins at this byte of the batch. An identity has the digits of a handle alone, and
/// one that begins with 0x names nothing.
pub fn identity(start: u32) -> NativeIdentity {
    mssql_request_statement_identity(&digits("02"), start, -1, 7).expect("a statement begins at an even byte")
}

/// The handle of a plan of the batch, as a binary literal.
pub fn plan(byte: &str) -> Handle {
    format!("0x{}", digits(byte)).into()
}

/// Where the plan cache has the statement with [`identity`], with the plan `01`.
pub fn locator(start: u32) -> CachedStatementLocator {
    CachedStatementLocator::of(&identity(start), plan("01")).expect("a statement and its plan")
}
