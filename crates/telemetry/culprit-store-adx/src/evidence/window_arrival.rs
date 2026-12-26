//! How much of a window of one database has arrived. The publications are read back to the start of the window, because an
//! interval can't be read before it starts, and an analysis can't be written before its input.
use super::AdxReadStore;
use crate::{client::QueryRequest, response::Column};
use culprit_evidence::analytical::{
    evidence::{HISTORY_LOOKBACK_DAYS, PublishedResourceContent, PublishedResourceQuery, RECENT_INTERVALS},
    query_helpers::render_friendly_query,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, derived_diagnosis::DerivedInputRole, error_detail::DeliveryProblem};
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.database, &request.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let parameters = BTreeMap::from([
        ("pContract".into(), json!(contract.id()?)),
        ("pSchema".into(), json!(contract.schema_digest())),
        ("pRecovery".into(), json!(request.recovery_store_id)),
        ("pDatabase".into(), json!(database.key())),
        ("pAsOf".into(), json!(request.selection.as_of)),
        ("pFrom".into(), json!(window.from)),
        ("pUntil".into(), json!(window.until)),
        ("pHistory".into(), json!(PublishedResourceContent::QueryHistory.observation_kind())),
        ("pAnalysis".into(), json!(PublishedResourceContent::DerivedDiagnosis.observation_kind())),
        ("pObserved".into(), json!(DerivedInputRole::Observation)),
    ]);
    let query = render_friendly_query(
        include_str!("../kql/window_arrival.kql"),
        &[
            ("$PUBLISHED", store.catalog.publication().table().into()),
            ("$LOOKBACK", format!("{HISTORY_LOOKBACK_DAYS}d")),
            ("$RECENT", RECENT_INTERVALS.to_string()),
        ],
    )?;
    let columns: Vec<_> = [
        ("Unanalyzed", "long"),
        ("Captures", "long"),
        ("Awaited", "long"),
        ("NewestAt", "string"),
        ("History", "string"),
    ]
    .map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() })
    .into();
    let request = QueryRequest {
        text: format!(
            "declare query_parameters(pContract:string,pSchema:string,pRecovery:string,pDatabase:string,pAsOf:datetime,pFrom:datetime,pUntil:datetime,pHistory:string,pAnalysis:string,pObserved:string);\n{query}"
        ),
        parameters,
        columns: columns.clone(),
        row_limit: 1,
        byte_limit,
    };
    let table = store.query.query(request).await?;
    if table.columns != columns {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
