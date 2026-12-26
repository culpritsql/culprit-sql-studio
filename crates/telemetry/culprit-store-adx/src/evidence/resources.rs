//! Bounded Kusto search of existing publication rows. Labels come from authenticated original metadata later.
use super::{
    AdxReadStore,
    cursor::{self, Key},
};
use crate::{client::QueryRequest, response::Column};
use culprit_evidence::analytical::{
    evidence::{PublishedResourceClock, PublishedResourceContent, PublishedResourceQuery},
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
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
    let database = if let Some(database) = &request.database {
        declarations.push("pDatabase:string");
        parameters.insert("pDatabase".into(), json!(database.key()));
        "| where DatabaseSelector == pDatabase\n"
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
    let (before, content) = match request.content {
        PublishedResourceContent::EarlyWarnings => {
            (super::warnings::standing(store, &request.rules)?, format!("{content}| where RangeId in (Standing)\n"))
        }
        PublishedResourceContent::All
        | PublishedResourceContent::DerivedDiagnosis
        | PublishedResourceContent::QueryHistory => (String::new(), content),
    };
    let window = if let Some(window) = &request.selection.window {
        declarations.extend(["pFrom:datetime", "pUntil:datetime"]);
        parameters.extend([("pFrom".into(), json!(window.from)), ("pUntil".into(), json!(window.until))]);
        match request.clock {
            PublishedResourceClock::Acquisition => "| where CollectedFrom < pUntil and CollectedUntil >= pFrom\n",
            PublishedResourceClock::NativeWindowCandidates => {
                "| where isnull(IntervalFrom) or isnull(IntervalUntil) or (IntervalFrom <= pUntil and IntervalUntil >= pFrom)\n"
            }
        }
    } else {
        ""
    };
    let after = if let Some(cursor) = &request.selection.after {
        declarations.extend(["pAfterResource:string", "pAfterSource:string", "pAfterRange:string"]);
        parameters.extend([
            ("pAfterResource".into(), json!(cursor.position.resource_id)),
            ("pAfterSource".into(), json!(cursor.position.source_id)),
            ("pAfterRange".into(), json!(cursor.position.range_id)),
        ]);
        cursor::after(&[
            Key::Text("ResourceId", "pAfterResource"),
            Key::Text("SourceId", "pAfterSource"),
            Key::Text("RangeId", "pAfterRange"),
        ])
    } else {
        String::new()
    };
    let columns = schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(", ");
    let text = format!(
        "declare query_parameters({});\n{before}{}\n| where ContractId == pContract and SchemaDigest == pSchema and RecoveryStoreId == pRecovery and ResourceKind == 'database'\n| where CollectedUntil <= pAsOf\n{database}{content}{window}{after}| project {}\n| distinct {columns}\n| order by ResourceId asc, SourceId asc, RangeId asc\n| take {}",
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

/// Both halves read the publications of one database, collected between the start of the window and the cutoff. An
/// interval can't be read before it starts, and an analysis can't be written before its input.
pub(super) async fn unanalyzed(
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
    ]);
    let published = format!(
        "{}\n| where ContractId == pContract and SchemaDigest == pSchema and RecoveryStoreId == pRecovery and ResourceKind == 'database' and DatabaseSelector == pDatabase\n| where CollectedUntil >= pFrom and CollectedUntil <= pAsOf\n| where {} ==",
        store.catalog.publication().table(),
        super::OBSERVATION_KIND
    );
    let text = format!(
        "declare query_parameters(pContract:string,pSchema:string,pRecovery:string,pDatabase:string,pAsOf:datetime,pFrom:datetime,pUntil:datetime,pHistory:string,pAnalysis:string);\nlet Analyzed={published} pAnalysis\n| mv-expand Input=parse_json(SourceDescription).observation.data.inputs\n| distinct ObservationId=tostring(Input.capture.capture.observation_id)\n| extend IsInput=true;\n{published} pHistory and IntervalFrom < pUntil and IntervalUntil > pFrom\n| join kind=leftouter Analyzed on ObservationId\n| summarize Inputs=countif(IsInput) by SourceId,IntervalId\n| where Inputs == 0\n| summarize Intervals=count()"
    );
    let columns = vec![Column { column_name: "Intervals".into(), column_type: "long".into() }];
    let request = QueryRequest { text, parameters, columns: columns.clone(), row_limit: 1, byte_limit };
    let table = store.query.query(request).await?;
    if table.columns != columns {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
