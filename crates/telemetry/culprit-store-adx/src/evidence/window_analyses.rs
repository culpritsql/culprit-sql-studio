//! Which analyses answer a window of one database, the worst case first.
use super::AdxReadStore;
use crate::{
    client::QueryRequest,
    query_assets::ranked_cases::{Analyses, is_made_by},
    response::Column,
};
use culprit_evidence::analytical::{
    evidence::{PublishedResourceContent, PublishedResourceQuery},
    query_helpers::render_friendly_query,
    ranked_answers::OPEN_WITHOUT_NEWS_DAYS,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(_), Some(window)) = (&request.database, &request.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let after = request.selection.after.as_ref().map(|cursor| cursor.position.range_id.as_str());
    let mut parameters = BTreeMap::from([
        ("pContract".into(), json!(contract.id()?)),
        ("pSchema".into(), json!(contract.schema_digest())),
        ("pRecovery".into(), json!(request.recovery_store_id)),
        ("pAsOf".into(), json!(request.selection.as_of)),
        ("pFrom".into(), json!(window.from)),
        ("pUntil".into(), json!(window.until)),
        ("pHistory".into(), json!(PublishedResourceContent::QueryHistory.observation_kind())),
        ("pAnalysis".into(), json!(PublishedResourceContent::DerivedDiagnosis.observation_kind())),
        ("pAfterRange".into(), json!(after.unwrap_or_default())),
    ]);
    let databases = super::databases(request, &mut parameters);
    let declared: String = databases.iter().map(|name| format!("{name}:string,")).collect();
    let row_limit = request.selection.page_rows as usize + 1;
    let table = |stream| Ok::<_, Error>(store.catalog.get(stream)?.table().to_owned());
    let analyses = Analyses {
        published: "Published",
        is_configured: &is_made_by(&request.rules)?,
        stored: "ContractId == pContract and CollectedUntil <= pAsOf",
    };
    let query = render_friendly_query(
        include_str!("../kql/window_analyses.kql"),
        &[
            ("$DATABASES", databases.join(",")),
            ("$PUBLISHED", store.catalog.publication().table().into()),
            ("$OPEN_FOR", format!("{OPEN_WITHOUT_NEWS_DAYS}d")),
            ("$RANKED_CASES", analyses.ranked_cases()?),
            ("$INCIDENTS", table(TelemetryStream::DerivedIncidents)?),
            ("$FINDINGS", table(TelemetryStream::DerivedFindings)?),
            ("$CHANGES", table(TelemetryStream::DerivedChanges)?),
            ("$PAGE", row_limit.to_string()),
        ],
    )?;
    let columns: Vec<_> = [
        ("RangeId", "string"),
        ("Cases", "long"),
        ("Analyses", "long"),
        ("Own", "long"),
        ("Unread", "long"),
        ("CasesUntil", "long"),
        ("CasesHere", "string"),
    ]
    .map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() })
    .into();
    let request = QueryRequest {
        text: format!(
            "declare query_parameters(pContract:string,pSchema:string,pRecovery:string,{declared}pAsOf:datetime,pFrom:datetime,pUntil:datetime,pHistory:string,pAnalysis:string,pAfterRange:string);\n{query}"
        ),
        parameters,
        columns: columns.clone(),
        row_limit,
        byte_limit,
    };
    let table = store.query.query(request).await?;
    if table.columns != columns {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
