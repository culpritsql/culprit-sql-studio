//! Whether Azure SQL Database keeps an audit trail. The setting lies outside the database, once for the server and once for
//! each database, and the one of the server holds for all of its databases.
//!
//! No other cloud is asked. The flexible servers of Azure and Amazon RDS keep this in the settings of the engine, which a
//! login of the database reads itself.

use crate::{AzureCloud, discovery as discover, metrics::azure::SQL_SERVERS};
use culprit_model::{
    SourceId,
    coverage::{SourceOutcome, SourceState},
    error::{Error, FailureClass, HttpFailure, Result},
    i18n::Message,
    limits::OBSERVE_TIMEOUT,
    message,
    posture::AUDIT_TRAIL_SOURCE,
};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::Instant;

const API_VERSION: &str = "2021-11-01";
const OF_THE_SERVER: (&str, &str) = ("auditingSettings/default", "Microsoft.Sql/servers/auditingSettings/read");
const RIGHT_ON_A_DATABASE: &str = "Microsoft.Sql/servers/databases/auditingSettings/read";

/// When this read gives up. The posture's other facts are there by then, and they aren't lost because of it.
pub(super) fn deadline() -> Instant {
    Instant::now() + OBSERVE_TIMEOUT.saturating_sub(Duration::from_secs(1))
}

pub(super) async fn read(
    client: &AzureCloud,
    server_id: &str,
    database: &str,
    deadline: Instant,
) -> (Option<bool>, SourceOutcome) {
    let answer = tokio::time::timeout_at(deadline, is_kept(client, server_id, database)).await;
    let (is_kept, reason) = match answer {
        Ok(Ok(is_kept)) => (Some(is_kept), None),
        Ok(Err(reason)) => (None, Some(reason)),
        Err(_) => (None, Some(unanswered())),
    };
    let state = if is_kept.is_some() { SourceState::Collected } else { SourceState::Unavailable };
    let source = SourceId::parse(AUDIT_TRAIL_SOURCE).expect("a valid source identifier");
    (is_kept, SourceOutcome { source, state, reason: reason.map(Into::into) })
}

/// Only both settings together can say that there is none.
async fn is_kept(client: &AzureCloud, server_id: &str, database: &str) -> std::result::Result<bool, Message> {
    let settings = discover::ResourceSettings::of(client, server_id, SQL_SERVERS).await.map_err(|_| unanswered())?;
    let of_database = format!("databases/{database}/auditingSettings/default");
    for (setting, right) in [OF_THE_SERVER, (of_database.as_str(), RIGHT_ON_A_DATABASE)] {
        let auditing: Result<Auditing> = settings.read(setting, API_VERSION).await;
        match auditing.map_err(|error| unread(&error, right))?.properties.state {
            State::Enabled => return Ok(true),
            State::Disabled => {}
        }
    }
    Ok(false)
}

#[derive(Deserialize)]
struct Auditing {
    properties: Properties,
}

#[derive(Deserialize)]
struct Properties {
    state: State,
}

#[derive(Deserialize)]
enum State {
    Enabled,
    Disabled,
}

fn unread(error: &Error, right: &str) -> Message {
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    if class == Some(FailureClass::Http(HttpFailure::Authentication)) {
        let right = culprit_model::i18n::MessageValue::name(right);
        return message!("engine.cloud.azure.audit_trail.hidden", right = right);
    }
    unanswered()
}

fn unanswered() -> Message {
    message!("engine.cloud.azure.audit_trail.unanswered")
}

#[cfg(test)]
mod tests;
