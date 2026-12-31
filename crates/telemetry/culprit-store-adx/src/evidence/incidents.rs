//! Candidate filters never establish original native identity or incident causality.
use super::{
    AdxReadStore,
    cursor::{self, Key},
};
use crate::{client::QueryRequest, query_assets::string};
use culprit_evidence::analytical::{
    evidence::{IncidentCandidatePosition, IncidentCandidateSelection, IncidentDiscoveryRequest},
    query_helpers::ended_lifecycles,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &AdxReadStore,
    contract: &Contract,
    request: &IncidentDiscoveryRequest,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate()?;
    let schema = store.catalog.get(TelemetryStream::DerivedIncidents)?;
    let mut parameters = BTreeMap::from([
        ("pContract".into(), json!(contract.id()?)),
        ("pSchema".into(), json!(contract.schema_digest())),
        ("pRecordedBefore".into(), json!(request.recorded_before)),
    ]);
    let mut declarations = vec!["pContract:string", "pSchema:string", "pRecordedBefore:datetime"];
    let targets = match &request.selection {
        IncidentCandidateSelection::Around { database, .. } | IncidentCandidateSelection::Episode { database, .. } => {
            declarations.push("pDatabase:string");
            parameters.insert("pDatabase".into(), json!(database.key()));
            "DatabaseSelector == pDatabase".into()
        }
        IncidentCandidateSelection::Open { targets, any_server, .. } => {
            let targets = targets.iter().map(|target| string(target.key())).collect::<Result<Vec<_>>>()?;
            let any_server = if *any_server { "ResourceKind != 'database' or " } else { "" };
            format!("({any_server}DatabaseSelector in ({}))", targets.join(", "))
        }
    };
    let mut newest = String::new();
    let selected = match &request.selection {
        IncidentCandidateSelection::Around { from, until, .. } => {
            declarations.extend(["pFrom:datetime", "pUntil:datetime"]);
            parameters.extend([("pFrom".into(), json!(from)), ("pUntil".into(), json!(until))]);
            "((OriginalObservedFrom < pUntil and OriginalObservedUntil >= pFrom) or (RecordedAt >= pFrom and RecordedAt < pUntil) or (OriginalIntervalFrom < pUntil and OriginalIntervalUntil >= pFrom))"
        }
        IncidentCandidateSelection::Episode { episode_id, controller_version, .. } => {
            declarations.extend(["pEpisode:string", "pController:long"]);
            parameters
                .extend([("pEpisode".into(), json!(episode_id)), ("pController".into(), json!(controller_version))]);
            "EpisodeId == pEpisode and ControllerVersion == pController"
        }
        IncidentCandidateSelection::Open { from, .. } => {
            declarations.push("pFrom:datetime");
            parameters.insert("pFrom".into(), json!(from));
            // The newest one is chosen by small columns. An analysis can have several revisions of one incident.
            newest = format!(
                "let CulpritOpen = {}\n| where ContractId == pContract and SchemaDigest == pSchema and HasDatabaseSelector and {targets}\n| where RecordedAt <= pRecordedBefore and CollectedUntil >= pFrom\n| extend CulpritRevision = tostring(Revision)\n| extend CulpritOrder = strcat(strrep('0', 20 - strlen(CulpritRevision)), CulpritRevision, format_datetime(CollectedUntil, 'yyyyMMddHHmmssfffffff'), RangeId)\n| summarize arg_max(CulpritOrder, CulpritRevision, RangeId, Lifecycle) by EpisodeId, ControllerVersion\n| where Lifecycle !in ({})\n| project CulpritRow = strcat(EpisodeId, ControllerVersion, '/', CulpritRevision, '/', RangeId);\n",
                schema.table(),
                ended_lifecycles(string)?,
            );
            "strcat(EpisodeId, ControllerVersion, '/', tostring(Revision), '/', RangeId) in (CulpritOpen)"
        }
    };
    let after = if let Some(cursor) = &request.after {
        declarations.extend([
            "pAfterEpisode:string",
            "pAfterController:long",
            "pAfterDigits:long",
            "pAfterRevision:string",
            "pAfterRange:string",
            "pAfterBatch:string",
            "pAfterOrdinal:long",
        ]);
        cursor_parameters(&mut parameters, &cursor.position);
        cursor::after(&[
            Key::Text("EpisodeId", "pAfterEpisode"),
            Key::Number("ControllerVersion", "pAfterController"),
            Key::Number("strlen(tostring(Revision))", "pAfterDigits"),
            Key::Text("tostring(Revision)", "pAfterRevision"),
            Key::Text("RangeId", "pAfterRange"),
            Key::Text("BatchId", "pAfterBatch"),
            Key::Number("RowOrdinal", "pAfterOrdinal"),
        ])
    } else {
        String::new()
    };
    let columns = schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(", ");
    let text = format!(
        "declare query_parameters({});\n{newest}{}\n| where ContractId == pContract and SchemaDigest == pSchema and HasDatabaseSelector and {targets}\n| where RecordedAt <= pRecordedBefore and ({selected})\n{after}| project {}\n| distinct {columns}\n| extend RevisionDigits = strlen(Revision)\n| order by EpisodeId asc, ControllerVersion asc, RevisionDigits asc, Revision asc, RangeId asc, BatchId asc, RowOrdinal asc\n| take {}\n| project-away RevisionDigits",
        declarations.join(","),
        schema.table(),
        schema.verification_projection(),
        request.page_rows + 1,
    );
    let table = store
        .query
        .query(QueryRequest {
            text,
            parameters,
            columns: schema.verification_columns(),
            row_limit: request.page_rows as usize + 1,
            byte_limit,
        })
        .await?;
    if table.columns != schema.verification_columns() {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
fn cursor_parameters(parameters: &mut BTreeMap<String, Value>, position: &IncidentCandidatePosition) {
    parameters.extend([
        ("pAfterEpisode".into(), json!(position.episode_id)),
        ("pAfterController".into(), json!(position.controller_version)),
        ("pAfterDigits".into(), json!(position.revision.decimal_digits())),
        ("pAfterRevision".into(), json!(position.revision)),
        ("pAfterRange".into(), json!(position.range_id)),
        ("pAfterBatch".into(), json!(position.batch_id)),
        ("pAfterOrdinal".into(), json!(position.row_ordinal)),
    ]);
}
