//! Bounded Kusto per-resource head discovery. Candidate hints are authenticated against committed manifests later.
use super::{
    AdxReadStore,
    cursor::{self, Key},
};
use crate::client::QueryRequest;
use culprit_evidence::analytical::{evidence::FleetResourceQuery, read_store::AnalyticalReadPage};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &FleetResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let schema = store.catalog.publication();
    let mut parameters = BTreeMap::from([
        ("pContract".into(), json!(contract.id()?)),
        ("pSchema".into(), json!(contract.schema_digest())),
        ("pRecovery".into(), json!(request.recovery_store_id)),
        ("pAsOf".into(), json!(request.selection.as_of)),
    ]);
    let mut declarations = vec!["pContract:string", "pSchema:string", "pRecovery:string", "pAsOf:datetime"];
    let window = if let Some(window) = &request.selection.window {
        declarations.extend(["pFrom:datetime", "pUntil:datetime"]);
        parameters.extend([("pFrom".into(), json!(window.from)), ("pUntil".into(), json!(window.until))]);
        "| where CollectedFrom < pUntil and CollectedUntil >= pFrom\n"
    } else {
        ""
    };
    let content = if let Some(kind) = request.content.observation_kind() {
        declarations.push("pObservation:string");
        parameters.insert("pObservation".into(), json!(kind));
        format!("| where {} == pObservation\n", super::OBSERVATION_KIND)
    } else {
        String::new()
    };
    let after = if let Some(cursor) = &request.selection.after {
        declarations.push("pAfterResource:string");
        parameters.insert("pAfterResource".into(), json!(cursor.resource_id));
        cursor::after(&[Key::Text("ResourceId", "pAfterResource")])
    } else {
        String::new()
    };
    let named = if let Some(name) = &request.name {
        declarations.push("pName:string");
        parameters.insert("pName".into(), json!(name));
        format!(
            "| extend CulpritDisplay = parse_json(SourceDescription).observation.data.display\n| where {} == 'derived-diagnosis' and (tostring(CulpritDisplay.connection_alias) == pName or tostring(CulpritDisplay.database_name) == pName)\n",
            super::OBSERVATION_KIND
        )
    } else {
        String::new()
    };
    let targets = if request.name.is_some() { "isnotempty(DatabaseSelector)" } else { "ResourceKind == 'database'" };
    let columns = schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(", ");
    // The newest one is chosen by small columns. To parse the source of every publication would take longer with every
    // week of the archive.
    let text = format!(
        "declare query_parameters({});\nlet CulpritPublished = {}\n| where ContractId == pContract and SchemaDigest == pSchema and RecoveryStoreId == pRecovery and {targets}\n| where CollectedUntil <= pAsOf\n{window}{content}{after};\nlet CulpritNewest = CulpritPublished\n| extend CulpritOrder = strcat(iff(SourceDescription has '\"kind\":\"derived-diagnosis\"', '1', '0'), format_datetime(CollectedUntil, 'yyyyMMddHHmmssfffffff'), SourceId, RangeId)\n| summarize arg_max(CulpritOrder, RangeId) by ResourceId\n| project RangeId;\nCulpritPublished\n| where RangeId in (CulpritNewest)\n{named}| project {}\n| distinct {columns}\n| order by ResourceId asc\n| take {}",
        declarations.join(","),
        schema.table(),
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
    if table.columns != schema.verification_columns() {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
