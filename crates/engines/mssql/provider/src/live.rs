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

const LIVE_ACTIVITY_ROWS: u32 = 10_000;
const LIVE_ACTIVITY_PAGE_BYTES: u32 = 8 * 1024 * 1024;
const LIVE_STATEMENT_TIMEOUT_MS: u32 = 10_000;
const LIVE_ACTION_QUERIES: u32 = 9;

pub(crate) async fn collect_with_database(
    pool: std::sync::Arc<Pool>,
    host: String,
    port: u16,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use crate::activity::{IdentityDetail, ReadOptions};
    use culprit_protocol::CollectionBudget;
    let mut budget = CollectionBudget {
        max_snapshot_rows: LIVE_ACTIVITY_ROWS,
        page_bytes: LIVE_ACTIVITY_PAGE_BYTES,
        statement_timeout_ms: LIVE_STATEMENT_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    if qualify_actions {
        budget.max_queries = LIVE_ACTION_QUERIES;
    }
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let mut reader = crate::activity::open(pool, options, host, port)?;
    collect_native_from(&mut reader, qualify_actions).await
}

pub(crate) async fn collect_native_from<R: crate::read::NativeRead>(
    reader: &mut crate::activity::ActivityReader<R>,
    qualify_actions: bool,
) -> Result<(LiveReading, DatabaseIdentity)> {
    use culprit_protocol::{CollectionStop, SourceShutdown};
    let result = read(reader, qualify_actions).await;
    if reader.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}
