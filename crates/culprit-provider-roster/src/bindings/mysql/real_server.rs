//! Tests against a real MySQL or MariaDB, which a script in `dev` starts. They read through the collector, as the
//! service does. The script asks for the tests that need the server; otherwise they are ignored.
use crate::{Provider, ProviderReadContext, mysql::MysqlBinding};
use culprit_model::error::Result;
use culprit_portable_roster::builtin_roster;
use culprit_protocol::connection::ConnectionSpec;
use std::sync::Arc;

mod blocking;
mod channel_replication;
mod operational;
mod progress;
mod replication;
mod replication_movement;
mod retained;
mod scan;
mod scheduled_events;
mod settings;

fn provider(spec: &ConnectionSpec) -> Result<Box<dyn Provider>> {
    let owner = builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL)?;
    Ok(Box::new(MysqlBinding::open(spec, owner, ProviderReadContext::unobserved())?))
}

fn capture_roster() -> Arc<culprit_model::Roster> {
    Arc::new(builtin_roster())
}
