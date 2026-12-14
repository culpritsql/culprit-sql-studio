//! The driver owns the PostgreSQL session through generation checks and settlement.
use culprit_model::{Environment, Result, SessionAction};
use culprit_pgwire_host::{Connector, ReadSession};
use culprit_postgres_knowledge::{backend_activity::LiveSessions, family::session::actions, reads::sessions};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};

pub(crate) async fn live(connector: &Connector, environment: Environment) -> Result<LiveSessions> {
    let budget = crate::execution::live_sessions_budget();
    let mut reader = ReadSession::new(connector.clone(), budget.clone());
    let result =
        sessions::live(&mut reader, &connector.host, connector.port, connector.owner(), environment, &budget).await;
    reader.finish(result).await
}

pub(crate) async fn interrupt(
    connector: &Connector,
    environment: Environment,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let budget = actions::action_budget(environment, sessions::ACTION_QUERIES)?;
    let mut reader = ReadSession::new(connector.clone(), budget.clone());
    let result = sessions::interrupt_from(&mut reader, &connector.host, connector.port, target, action, &budget).await;
    reader.finish(result).await
}
