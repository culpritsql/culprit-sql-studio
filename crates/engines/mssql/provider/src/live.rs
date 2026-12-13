#[cfg(test)]
use culprit_model::SessionAction;
use culprit_model::{DatabaseIdentity, Result};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::reads::action::{
    cancel_unsupported, own_session, session_gone, system_session,
};
use culprit_mssql_knowledge::activity::{live::LiveReading, reads::held::live::read};

use crate::conn::Pool;
mod actions;
pub(crate) use actions::interrupt;
#[cfg(test)]
mod tests;

pub(crate) async fn collect_with_database(
    pool: std::sync::Arc<Pool>,
    host: String,
    port: u16,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    let options = culprit_mssql_knowledge::activity::reads::held::live::options(qualify_actions);
    let mut reader = crate::activity::open(pool, options, host, port)?;
    collect_native_from(&mut reader, qualify_actions).await
}

pub(crate) async fn collect_native_from<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    let result = read(reader, qualify_actions).await;
    culprit_protocol::confirm_shutdown(reader.close().await, result)
}
