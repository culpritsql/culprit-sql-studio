//! A statement a person started has finished only when PostgreSQL says so.
use crate::PostgresProvider as Provider;
use culprit_postgres_portable::ID as ENGINE;

#[path = "../../../../../tests/support/pgwire_interruptions.rs"]
mod wire;
