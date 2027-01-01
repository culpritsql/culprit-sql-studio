//! Bounded ClickHouse per-resource head discovery; candidates are verified against committed manifests later.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, schema::quote};
use culprit_evidence::analytical::{evidence::FleetResourceQuery, read_store::AnalyticalReadPage};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::Result;
use culprit_protocol::derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE;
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
    let content = if let Some(kind) = request.content.observation_kind() {
        parameters.insert("observation".into(), kind.into());
        " AND JSONExtractString(SourceDescription,'observation','kind')={observation:String}"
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
        parameters.extend([("name".into(), name.clone()), ("analyses".into(), DERIVED_DIAGNOSIS_SOURCE.into())]);
        " AND SourceName={analyses:String} AND (ConnectionAlias={name:String} OR DatabaseName={name:String})"
    } else {
        ""
    };
    let targets = if request.name.is_some() { "isNotNull(DatabaseSelector)" } else { "ResourceKind='database'" };
    let columns = schema.column_names();
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND {targets} AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}}){window}{content}{after}",
        quote(schema.table())
    );
    // Only the newest one says how a database is called.
    let text = format!(
        "SELECT {} FROM (SELECT DISTINCT {columns} FROM {published} AND RangeId IN (SELECT argMax(RangeId,(position(SourceDescription,'\"kind\":\"derived-diagnosis\"')>0,CollectedUntil,SourceId,RangeId)) FROM {published} GROUP BY ResourceId)) WHERE 1{named} ORDER BY ResourceId ASC LIMIT {}",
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
