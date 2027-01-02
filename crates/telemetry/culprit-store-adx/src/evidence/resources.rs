//! Bounded Kusto search of existing publication rows. Labels come from authenticated original metadata later.
use super::{
    AdxReadStore,
    cursor::{self, Key},
};
use crate::client::QueryRequest;
use culprit_evidence::analytical::{
    evidence::{PublishedResourceClock, PublishedResourceContent, PublishedResourceQuery},
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::json;
use std::collections::BTreeMap;

/// A number that the publication has about a read of a state.
fn in_snapshot(path: &str) -> String {
    format!("tolong(parse_json(SourceDescription).observation.data.snapshot.{path})")
}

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
    let mut declarations: Vec<String> =
        ["pContract:string", "pSchema:string", "pRecovery:string", "pAsOf:datetime"].map(Into::into).into();
    let databases = super::databases(request, &mut parameters);
    declarations.extend(databases.iter().map(|name| format!("{name}:string")));
    let database = match databases.is_empty() {
        true => "| where ResourceKind == 'database'\n".to_owned(),
        false => format!("| where DatabaseSelector in ({})\n", databases.join(",")),
    };
    let content = if let Some(kind) = request.content.observation_kind() {
        declarations.push("pObservation:string".into());
        parameters.insert("pObservation".into(), json!(kind));
        format!("| where {} == pObservation\n", super::OBSERVATION_KIND)
    } else {
        String::new()
    };
    let (before, content) = match request.content {
        PublishedResourceContent::EarlyWarnings => (
            super::warnings::standing(store, &request.rules, &databases.join(","))?,
            format!("{content}| where RangeId in (Standing)\n"),
        ),
        PublishedResourceContent::All
        | PublishedResourceContent::DerivedDiagnosis
        | PublishedResourceContent::QueryHistory
        | PublishedResourceContent::Activity
        | PublishedResourceContent::LoggedFailures => (String::new(), content),
        PublishedResourceContent::FoundFailures => {
            (String::new(), format!("{content}| where {} > 0\n", in_snapshot("records")))
        }
        PublishedResourceContent::MissingEntries => {
            let [without_zone, unreadable] =
                ["without_zone", "unreadable"].map(|entries| in_snapshot(&format!("sources[0].unread_log.{entries}")));
            let skipped = "parse_json(SourceDescription).observation.data.snapshot.sources[0].unread_log.skipped";
            let any = format!("{without_zone} > 0 or {unreadable} > 0 or isnotnull({skipped})");
            (String::new(), format!("{content}| where {any}\n"))
        }
    };
    let window = if let Some(window) = &request.selection.window {
        declarations.extend(["pFrom:datetime", "pUntil:datetime"].map(Into::into));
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
        declarations.extend(["pAfterResource:string", "pAfterSource:string", "pAfterRange:string"].map(Into::into));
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
        "declare query_parameters({});\n{before}{}\n| where ContractId == pContract and SchemaDigest == pSchema and RecoveryStoreId == pRecovery\n| where CollectedUntil <= pAsOf\n{database}{content}{window}{after}| project {}\n| distinct {columns}\n| order by ResourceId asc, SourceId asc, RangeId asc\n| take {}",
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
