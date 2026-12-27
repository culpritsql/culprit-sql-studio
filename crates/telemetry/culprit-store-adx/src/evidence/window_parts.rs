//! What was read about a window of one database besides its query history, in the order in which it is worth reading.
use super::{AdxReadStore, OBSERVATION_KIND};
use crate::{client::QueryRequest, query_assets::string, response::Column};
use culprit_evidence::analytical::{
    evidence::{MAX_WINDOW_PARTS, PublishedResourceContent, WindowPartsQuery},
    query_helpers::render_friendly_query,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &WindowPartsQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.window.database, &request.window.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let moments: Vec<_> = request.catalogs_as_of.iter().map(|moment| moment.canonical()).collect();
    let parameters = BTreeMap::from([
        ("pContract".into(), json!(contract.id()?)),
        ("pSchema".into(), json!(contract.schema_digest())),
        ("pRecovery".into(), json!(request.window.recovery_store_id)),
        ("pDatabase".into(), json!(database.key())),
        ("pAsOf".into(), json!(request.window.selection.as_of)),
        ("pFrom".into(), json!(window.from)),
        ("pUntil".into(), json!(window.until)),
        ("pHistory".into(), json!(PublishedResourceContent::QueryHistory.observation_kind())),
        ("pAnalysis".into(), json!(PublishedResourceContent::DerivedDiagnosis.observation_kind())),
        ("pCatalogsAsOf".into(), json!(json!(moments).to_string())),
    ]);
    let catalogs = WindowPartsQuery::catalogs()?.iter().map(|name| string(name)).collect::<Result<Vec<_>>>()?.join(",");
    let query = render_friendly_query(
        include_str!("../kql/window_parts.kql"),
        &[
            ("$PUBLISHED", store.catalog.publication().table().into()),
            ("$CATALOGS", catalogs),
            ("$KIND", OBSERVATION_KIND.into()),
            ("$LIMIT", (MAX_WINDOW_PARTS + 1).to_string()),
        ],
    )?;
    let columns = vec![Column { column_name: "RangeId".into(), column_type: "string".into() }];
    let request = QueryRequest {
        text: format!(
            "declare query_parameters(pContract:string,pSchema:string,pRecovery:string,pDatabase:string,pAsOf:datetime,pFrom:datetime,pUntil:datetime,pHistory:string,pAnalysis:string,pCatalogsAsOf:string);\n{query}"
        ),
        parameters,
        columns: columns.clone(),
        row_limit: MAX_WINDOW_PARTS as usize + 1,
        byte_limit,
    };
    let table = store.query.query(request).await?;
    if table.columns != columns {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
