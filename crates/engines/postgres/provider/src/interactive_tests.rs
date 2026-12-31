//! A statement a person started has finished only when PostgreSQL says so.
use crate::PostgresProvider as Provider;
use culprit_model::statement_end::LeftBehind;
use culprit_postgres_portable::ID as ENGINE;

const STOPPED_CHANGE: LeftBehind = LeftBehind::Nothing;

#[path = "../../../../../tests/support/pgwire_interruptions.rs"]
mod wire;
