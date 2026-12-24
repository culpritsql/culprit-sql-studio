//! Keep native request progress on the original SQL Server transport.
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::progress::{
    MssqlProgress,
    reads::{present, read},
};
use std::sync::Arc;
pub(crate) async fn query_progress(pool: &Arc<Pool>, session: &str) -> Result<MssqlProgress> {
    let id = culprit_mssql_knowledge::activity::reads::session_id(session, culprit_mssql_knowledge::row::invalid_data)?;
    let captured = pool.observe(|reader| Box::pin(read(reader, id))).await?;
    present(session, captured)
}
