//! Candidate lookup shares native projection and limits with ordinary authenticated reads.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, query_assets::literal, schema::quote};
use culprit_evidence::analytical::{
    evidence::{IncidentCandidateSelection, IncidentDiscoveryRequest},
    query_helpers::ended_lifecycles,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::Result;
use culprit_protocol::TelemetryStream;
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &IncidentDiscoveryRequest,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate()?;
    let schema = store.catalog.get(TelemetryStream::DerivedIncidents)?;
    let mut parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recorded_before".into(), nanos(&request.recorded_before)?),
    ]);
    let targets = match &request.selection {
        IncidentCandidateSelection::Around { database, .. } | IncidentCandidateSelection::Episode { database, .. } => {
            parameters.insert("database".into(), database.key().into());
            "DatabaseSelector={database:String}".into()
        }
        IncidentCandidateSelection::Open { targets, any_server, .. } => {
            let targets = targets.iter().map(|target| literal(target.key())).collect::<Vec<_>>().join(",");
            let any_server = if *any_server { "ResourceKind!='database' OR " } else { "" };
            format!("isNotNull(DatabaseSelector) AND ({any_server}DatabaseSelector IN ({targets}))")
        }
    };
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND {targets} AND RecordedAt<=fromUnixTimestamp64Nano({{recorded_before:Int64}})",
        quote(schema.table())
    );
    let selected: String = match &request.selection {
        IncidentCandidateSelection::Around { from, until, .. } => {
            parameters.extend([("from".into(), nanos(from)?), ("until".into(), nanos(until)?)]);
            "((OriginalObservedFrom < fromUnixTimestamp64Nano({until:Int64}) AND OriginalObservedUntil >= fromUnixTimestamp64Nano({from:Int64})) OR (RecordedAt >= fromUnixTimestamp64Nano({from:Int64}) AND RecordedAt < fromUnixTimestamp64Nano({until:Int64})) OR (OriginalIntervalFrom < fromUnixTimestamp64Nano({until:Int64}) AND OriginalIntervalUntil >= fromUnixTimestamp64Nano({from:Int64})))".into()
        }
        IncidentCandidateSelection::Episode { episode_id, controller_version, .. } => {
            parameters.extend([
                ("episode".into(), episode_id.clone()),
                ("controller".into(), controller_version.to_string()),
            ]);
            "EpisodeId={episode:String} AND ControllerVersion={controller:Int64}".into()
        }
        IncidentCandidateSelection::Open { from, .. } => {
            parameters.insert("from".into(), nanos(from)?);
            // An analysis can have several revisions of one incident.
            format!(
                "(EpisodeId,ControllerVersion,Revision,RangeId) IN (SELECT EpisodeId,ControllerVersion,tupleElement(newest,1),tupleElement(newest,2) FROM (SELECT EpisodeId,ControllerVersion,argMax((Revision,RangeId,Lifecycle),(Revision,CollectedUntil,RangeId)) AS newest FROM {published} AND CollectedUntil>=fromUnixTimestamp64Nano({{from:Int64}}) GROUP BY EpisodeId,ControllerVersion) WHERE tupleElement(newest,3) NOT IN ({}))",
                ended_lifecycles(|name| Ok(literal(name)))?
            )
        }
    };
    let after = if let Some(cursor) = &request.after {
        let position = &cursor.position;
        parameters.extend([
            ("after_episode".into(), position.episode_id.clone()),
            ("after_controller".into(), position.controller_version.to_string()),
            ("after_digits".into(), position.revision.decimal_digits().to_string()),
            ("after_revision".into(), position.revision.to_string()),
            ("after_range".into(), position.range_id.clone()),
            ("after_batch".into(), position.batch_id.clone()),
            ("after_ordinal".into(), position.row_ordinal.to_string()),
        ]);
        " AND (EpisodeId,ControllerVersion,length(toString(Revision)),toString(Revision),RangeId,BatchId,RowOrdinal)>({after_episode:String},{after_controller:Int64},{after_digits:UInt64},{after_revision:String},{after_range:String},{after_batch:String},{after_ordinal:Int64})"
    } else {
        ""
    };
    let text = format!(
        "SELECT DISTINCT {} FROM {published} AND ({selected}){after} ORDER BY EpisodeId,ControllerVersion,length(toString(Revision)),toString(Revision),RangeId,BatchId,RowOrdinal LIMIT {}",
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
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
