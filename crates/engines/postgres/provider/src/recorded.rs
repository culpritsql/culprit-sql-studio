//! Driver execution for PostgreSQL dated configuration and index changes; SQL and decoding live in Knowledge.
use crate::read::{QueryRead, query_one};
use culprit_model::{
    Result,
    period::{epoch, sql_timestamp},
};
use culprit_pgwire_host::read::ArrayParameter;
use culprit_postgres_knowledge::{interactive, scan::CatalogChange};

pub async fn changes(client: &mut impl QueryRead, since: &str) -> Result<Vec<CatalogChange>> {
    let Some(since_t) = epoch(since) else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    let Some(row) = query_one(client, &interactive::recorded_reload_sql()).await? else { return Ok(out) };
    let (reload, commit_ts) = interactive::decode_reload_change(&row, since_t);
    if let Some(change) = reload {
        out.push(change);
    }
    if commit_ts {
        let Some(since_utc) = sql_timestamp(since).map(|t| format!("{t}+00")) else {
            return Ok(out);
        };
        let rows = client
            .query_array_rows(
                &interactive::recorded_indexes_sql(),
                ArrayParameter::Text(vec![since_utc]),
                interactive::RECORDED_MAX_INDEXES,
            )
            .await
            // Commit timestamps from before the setting was turned on raise an error on some versions; nothing to date then.
            .unwrap_or_default();
        for row in &rows {
            if let Some(change) = interactive::decode_index_created(row) {
                out.push(change);
            }
        }
    }
    Ok(out)
}
