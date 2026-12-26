//! How much of a window of one database has arrived. The publications are read back to the start of the window, because an
//! interval can't be read before it starts, and an analysis can't be written before its input. ClickHouse doesn't record
//! when a row arrived, so the time at which the data was collected stands for it.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, response::Column, schema::quote};
use culprit_evidence::analytical::{
    evidence::{HISTORY_LOOKBACK_DAYS, PublishedResourceContent, PublishedResourceQuery, RECENT_INTERVALS},
    query_helpers::render_friendly_query,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, derived_diagnosis::DerivedInputRole, error_detail::DeliveryProblem};
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.database, &request.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let kind = |content: PublishedResourceContent| content.observation_kind().unwrap_or_default().to_owned();
    let observed = serde_json::to_value(DerivedInputRole::Observation).ok();
    let observed =
        observed.as_ref().and_then(|role| role.as_str()).ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recovery".into(), request.recovery_store_id.clone()),
        ("database".into(), database.key().into()),
        ("as_of".into(), nanos(&request.selection.as_of)?),
        ("from".into(), nanos(&window.from)?),
        ("until".into(), nanos(&window.until)?),
        ("history".into(), kind(PublishedResourceContent::QueryHistory)),
        ("analysis".into(), kind(PublishedResourceContent::DerivedDiagnosis)),
        ("observed".into(), observed.into()),
    ]);
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND DatabaseSelector={{database:String}} AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}})",
        quote(store.catalog.publication().table())
    );
    let text = render_friendly_query(
        include_str!("../sql/window_arrival.sql"),
        &[
            ("$PUBLISHED", published),
            ("$WINDOW_FROM", "fromUnixTimestamp64Nano({from:Int64})".into()),
            ("$WINDOW_UNTIL", "fromUnixTimestamp64Nano({until:Int64})".into()),
            ("$LOOKBACK", HISTORY_LOOKBACK_DAYS.to_string()),
            ("$RECENT", RECENT_INTERVALS.to_string()),
        ],
    )?;
    let columns = [
        ("Unanalyzed", "UInt64"),
        ("Captures", "UInt64"),
        ("Awaited", "UInt64"),
        ("NewestAt", "String"),
        ("History", "String"),
    ]
    .map(|(name, kind)| Column { name: name.into(), kind: kind.into() });
    let request = QueryRequest { text, parameters, columns: columns.into(), row_limit: 1, byte_limit };
    let table = store.query.query(request).await?;
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
