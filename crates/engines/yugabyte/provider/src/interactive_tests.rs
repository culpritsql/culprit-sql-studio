//! A statement a person started has finished only when YugabyteDB says so.
use crate::YugabyteProvider as Provider;
use culprit_yugabyte_portable::ID as ENGINE;

#[path = "../../../../../tests/support/pgwire_interruptions.rs"]
mod wire;
