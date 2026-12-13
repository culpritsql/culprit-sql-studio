use super::inspection;
use culprit_model::Result;
use culprit_pgwire::rows::Row;
use culprit_pgwire_host::QueryRead;
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityBlockingStatus, ActivityWaitOwner, TransactionWaitOwner},
};
use inspection::{ActivityFrame, live_blocking::*};
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
mod native_tests;
mod tests;
