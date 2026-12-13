//! Interactive observations and session actions keep the original connection until settlement.
use culprit_model::{Environment, Result, SessionAction};
use culprit_pgwire_host::Connector;
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};
use culprit_yugabyte_knowledge::{
    interactive::YsqlSessions,
    reads::sessions::{actions, read_live},
};

pub(crate) async fn live(connector: &Connector, environment: Environment) -> Result<YsqlSessions> {
    let mut observed = crate::read::interactive_observe(connector.clone(), culprit_model::limits::OBSERVE_TIMEOUT);
    let result = read_live(&mut observed, &connector.host, connector.port, connector.owner(), environment).await;
    observed.finish(result).await
}

pub(crate) async fn interrupt(
    connector: &Connector,
    environment: Environment,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let budget =
        culprit_yugabyte_knowledge::family::session::actions::action_budget(environment, actions::ACTION_QUERIES)?;
    let mut reader = culprit_pgwire_host::ReadSession::new(connector.clone(), budget.clone());
    let result = actions::interrupt_from(&mut reader, &connector.host, connector.port, target, action, &budget).await;
    reader.finish(result).await
}
