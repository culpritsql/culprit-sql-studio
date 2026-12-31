//! A statement a person started has finished only when YugabyteDB says so.
use crate::YugabyteProvider as Provider;
use culprit_model::statement_end::LeftBehind;
use culprit_yugabyte_portable::ID as ENGINE;

/// The storage can have written a row before YSQL notices the request.
const STOPPED_CHANGE: LeftBehind = LeftBehind::Unknown;

#[path = "../../../../../tests/support/pgwire_interruptions.rs"]
mod wire;
