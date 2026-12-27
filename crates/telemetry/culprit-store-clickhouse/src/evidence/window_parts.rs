//! What was read about a window of one database besides its query history, in the order in which it is worth reading.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, query_assets::literal, response::Column, schema::quote};
use culprit_evidence::analytical::{
    evidence::{MAX_WINDOW_PARTS, PublishedResourceContent, WindowPartsQuery},
    query_helpers::render_friendly_query,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &WindowPartsQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.window.database, &request.window.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let kind = |content: PublishedResourceContent| content.observation_kind().unwrap_or_default().to_owned();
    let moments = request.catalogs_as_of.iter().map(|moment| nanos(&moment.canonical())).collect::<Result<Vec<_>>>()?;
    let parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recovery".into(), request.window.recovery_store_id.clone()),
        ("database".into(), database.key().into()),
        ("as_of".into(), nanos(&request.window.selection.as_of)?),
        ("from".into(), nanos(&window.from)?),
        ("until".into(), nanos(&window.until)?),
        ("history".into(), kind(PublishedResourceContent::QueryHistory)),
        ("analysis".into(), kind(PublishedResourceContent::DerivedDiagnosis)),
        ("catalogs_as_of".into(), format!("[{}]", moments.join(","))),
    ]);
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND DatabaseSelector={{database:String}} AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}})",
        quote(store.catalog.publication().table())
    );
    let catalogs = WindowPartsQuery::catalogs()?.iter().map(|name| literal(name)).collect::<Vec<_>>().join(",");
    let text = render_friendly_query(
        include_str!("../sql/window_parts.sql"),
        &[
            ("$PUBLISHED", published),
            ("$CATALOGS", catalogs),
            ("$WINDOW_FROM", "fromUnixTimestamp64Nano({from:Int64})".into()),
            ("$WINDOW_UNTIL", "fromUnixTimestamp64Nano({until:Int64})".into()),
            ("$LIMIT", (MAX_WINDOW_PARTS + 1).to_string()),
        ],
    )?;
    let columns = vec![Column { name: "RangeId".into(), kind: "String".into() }];
    let row_limit = MAX_WINDOW_PARTS as usize + 1;
    let request = QueryRequest { text, parameters, columns, row_limit, byte_limit };
    let table = store.query.query(request).await?;
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
