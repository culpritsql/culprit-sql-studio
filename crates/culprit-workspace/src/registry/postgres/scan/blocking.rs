use super::inspection;
use culprit_model::{ActivityScopeBasis, Result};
use culprit_pgwire::rows::Row;
use culprit_pgwire_host::QueryRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    activity::{ActivityBlockingStatus, ActivityWaitOwner, BlockingClosureStatus, TransactionWaitOwner},
};
use inspection::{ActivityFrame, decode_row, live_blocking::*};
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
mod native_tests;
mod tests;
