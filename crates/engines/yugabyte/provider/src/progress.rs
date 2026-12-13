//! The same held reader remains responsible for every progress request through shutdown.
use culprit_model::Result;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire::ObservedSession;
use culprit_pgwire_host::Connector;
pub use culprit_yugabyte_knowledge::reads::progress::bounded_budget;
use culprit_yugabyte_knowledge::{interactive::YsqlProgress, reads::progress::Request};

mod source;
pub use source::ProgressReader;

pub(crate) async fn read(connector: &Connector, id: &str, with_plan: bool) -> Result<(YsqlProgress, bool)> {
    let request = Request::parse(id)?;
    let mut session = crate::read::interactive_observe(connector.clone(), culprit_model::limits::OBSERVE_TIMEOUT);
    let result = request.observe(&mut session, with_plan, connector.owner()).await;
    session.finish(result).await
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn read_session(session: &ObservedSession, id: &str, with_plan: bool) -> Result<(YsqlProgress, bool)> {
    Request::parse(id)?
        .observe(&mut culprit_pgwire_host::BorrowedRead::new(session), with_plan, crate::fixture_owner())
        .await
}
