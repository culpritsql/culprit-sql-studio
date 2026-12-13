//! Source-qualified live targets and bounded administrative signals. KILL still has a check-to-signal race.
#[cfg(test)]
mod tests;

use crate::{
    connect::{Connector, Scope},
    read::{OwnedRead, QueryRead, ReadSession, confirmed_result},
};
use culprit_model::{Result, SessionAction};
use culprit_protocol::{CollectionBudget, SessionActionOutcome, SessionActionTarget};
use std::sync::Arc;

// Seven setup phases +five at either native source bound +one prepared target (two phases) +one KILL.
const ACTION_QUERIES: u32 = 20;

pub(crate) async fn interrupt(
    connector: Arc<Connector>,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let budget = CollectionBudget {
        max_queries: ACTION_QUERIES,
        statement_timeout_ms: culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        total_timeout_ms: culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        ..Default::default()
    };
    let mut reader = ReadSession::new(connector.clone(), budget, Scope::Server);
    interrupt_from(&mut reader, &connector, target, action).await
}

async fn interrupt_from<R: OwnedRead>(
    reader: &mut R,
    connector: &Connector,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let result = signal_from(reader, connector, target, action).await;
    confirmed_result(reader, result).await
}

async fn signal_from<R: QueryRead>(
    reader: &mut R,
    connector: &Connector,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let id = culprit_mysql_knowledge::reads::acquire::live::validate_signal(reader, connector.target(), target, action)
        .await?;
    let statement = culprit_mysql_knowledge::activity::kill_statement(action, id);
    // No further metadata or reconnect intervenes after the exact request check. MySQL KILL still selects a
    // connection/current request, not a native generation. A successful reply only accepts
    // the signal; it does not confirm completion. https://dev.mysql.com/doc/refman/8.4/en/kill.html
    reader.read(&statement, vec![], 0).await?;
    Ok(SessionActionOutcome::SignalSent)
}
