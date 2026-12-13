//! Keep native request progress on the original SQL Server transport.
use crate::{conn::Pool, read::invalid_data};
#[cfg(test)]
use crate::{
    read::{NativeRead, Parameter, ReadError},
    value::Rec,
};
use culprit_model::{Result, session_number};
#[cfg(test)]
use culprit_mssql_knowledge::plan_capture as mssql;
#[cfg(test)]
use culprit_mssql_knowledge::request_work::progress::reads::sql;
use culprit_mssql_knowledge::request_work::progress::{
    MssqlProgress,
    reads::{present, read},
};
#[cfg(test)]
use culprit_protocol::CollectionStop;
use std::sync::Arc;
pub(crate) async fn query_progress(pool: &Arc<Pool>, session: &str) -> Result<MssqlProgress> {
    let id = session_number(session)?;
    if id == 0 || id > i16::MAX as u64 || id.to_string() != session {
        return Err(invalid_data());
    }
    let captured = pool.observe(|reader| Box::pin(read(reader, id))).await?;
    present(session, captured)
}

#[cfg(test)]
mod operator_tests;

#[cfg(test)]
mod selected;
#[cfg(test)]
mod tests;
