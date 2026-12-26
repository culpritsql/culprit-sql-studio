//! Bounded ClickHouse per-resource head discovery; candidates are verified against committed manifests later.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, schema::quote};
use culprit_evidence::analytical::{evidence::FleetResourceQuery, read_store::AnalyticalReadPage};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::Result;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &FleetResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let schema = store.catalog.publication();
    let mut parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recovery".into(), request.recovery_store_id.clone()),
        ("as_of".into(), nanos(&request.selection.as_of)?),
    ]);
    let window = if let Some(window) = &request.selection.window {
        parameters.extend([("from".into(), nanos(&window.from)?), ("until".into(), nanos(&window.until)?)]);
        " AND CollectedFrom<fromUnixTimestamp64Nano({until:Int64}) AND CollectedUntil>=fromUnixTimestamp64Nano({from:Int64})"
    } else {
        ""
    };
    let after = if let Some(cursor) = &request.selection.after {
        parameters.insert("after_resource".into(), cursor.resource_id.clone());
        " AND ResourceId>{after_resource:String}"
    } else {
        ""
    };
    let named = if let Some(name) = &request.name {
        parameters.insert("name".into(), name.clone());
        " AND IsAnalysis AND (ConnectionAlias={name:String} OR DatabaseName={name:String})"
    } else {
        ""
    };
    let columns = schema.column_names();
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}}){window}{after}",
        quote(schema.table())
    );
    // The newest one is chosen by small columns, and only its own source is parsed for the name.
    let text = format!(
        "SELECT {} FROM (SELECT DISTINCT {columns},JSONExtractString(SourceDescription,'observation','kind')='derived-diagnosis' AS IsAnalysis,JSONExtractString(SourceDescription,'observation','data','display','database_name') AS DatabaseName,JSONExtractString(SourceDescription,'observation','data','display','connection_alias') AS ConnectionAlias FROM {published} AND RangeId IN (SELECT argMax(RangeId,(position(SourceDescription,'\"kind\":\"derived-diagnosis\"')>0,CollectedUntil,SourceId,RangeId)) FROM {published} GROUP BY ResourceId)) WHERE 1{named} ORDER BY ResourceId ASC LIMIT {}",
        schema.verification_projection(),
        request.selection.page_rows + 1,
    );
    let table = store
        .query
        .query(QueryRequest {
            text,
            parameters,
            columns: schema.verification_columns(),
            row_limit: request.selection.page_rows as usize + 1,
            byte_limit,
        })
        .await?;
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
