//! Existing publication schema and parameterized ClickHouse dialect; hints are not native authority.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, response::Column, schema::quote};
use culprit_evidence::analytical::{
    evidence::{PublishedResourceClock, PublishedResourceContent, PublishedResourceQuery},
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::BTreeMap;

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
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
    let database = if let Some(database) = &request.database {
        parameters.insert("database".into(), database.key().into());
        " AND DatabaseSelector={database:String}"
    } else {
        ""
    };
    let content = if let Some(kind) = request.content.observation_kind() {
        parameters.insert("observation".into(), kind.into());
        " AND JSONExtractString(SourceDescription,'observation','kind')={observation:String}"
    } else {
        ""
    };
    let standing = match request.content {
        PublishedResourceContent::EarlyWarnings => {
            format!(" AND RangeId IN ({})", super::warnings::standing(store, &request.rules)?)
        }
        PublishedResourceContent::All
        | PublishedResourceContent::DerivedDiagnosis
        | PublishedResourceContent::QueryHistory => String::new(),
    };
    let window = if let Some(window) = &request.selection.window {
        parameters.extend([("from".into(), nanos(&window.from)?), ("until".into(), nanos(&window.until)?)]);
        match request.clock {
            PublishedResourceClock::Acquisition => {
                " AND CollectedFrom<fromUnixTimestamp64Nano({until:Int64}) AND CollectedUntil>=fromUnixTimestamp64Nano({from:Int64})"
            }
            PublishedResourceClock::NativeWindowCandidates => {
                " AND (isNull(IntervalFrom) OR isNull(IntervalUntil) OR (IntervalFrom<=fromUnixTimestamp64Nano({until:Int64}) AND IntervalUntil>=fromUnixTimestamp64Nano({from:Int64})))"
            }
        }
    } else {
        ""
    };
    let after = if let Some(cursor) = &request.selection.after {
        parameters.extend([
            ("after_resource".into(), cursor.position.resource_id.clone()),
            ("after_source".into(), cursor.position.source_id.clone()),
            ("after_range".into(), cursor.position.range_id.clone()),
        ]);
        " AND (ResourceId,SourceId,RangeId)>({after_resource:String},{after_source:String},{after_range:String})"
    } else {
        ""
    };
    let text = format!(
        "SELECT DISTINCT {} FROM {} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}}){database}{content}{standing}{window}{after} ORDER BY ResourceId,SourceId,RangeId LIMIT {}",
        schema.verification_projection(),
        quote(schema.table()),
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

/// Both halves read the publications of one database, collected between the start of the window and the cutoff. An
/// interval can't be read before it starts, and an analysis can't be written before its input.
pub(super) async fn unanalyzed(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.database, &request.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let kind = |content: PublishedResourceContent| content.observation_kind().unwrap_or_default().to_owned();
    let parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recovery".into(), request.recovery_store_id.clone()),
        ("database".into(), database.key().into()),
        ("as_of".into(), nanos(&request.selection.as_of)?),
        ("from".into(), nanos(&window.from)?),
        ("until".into(), nanos(&window.until)?),
        ("history".into(), kind(PublishedResourceContent::QueryHistory)),
        ("analysis".into(), kind(PublishedResourceContent::DerivedDiagnosis)),
    ]);
    let published = format!(
        "FROM {} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND DatabaseSelector={{database:String}} AND CollectedUntil>=fromUnixTimestamp64Nano({{from:Int64}}) AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}}) AND JSONExtractString(SourceDescription,'observation','kind')=",
        quote(store.catalog.publication().table())
    );
    let analyzed = format!(
        "SELECT JSONExtractString(arrayJoin(JSONExtractArrayRaw(SourceDescription,'observation','data','inputs')),'capture','capture','observation_id') {published}{{analysis:String}}"
    );
    let text = format!(
        "SELECT count() AS Intervals FROM (SELECT SourceId,IntervalId {published}{{history:String}} AND IntervalFrom<fromUnixTimestamp64Nano({{until:Int64}}) AND IntervalUntil>fromUnixTimestamp64Nano({{from:Int64}}) GROUP BY SourceId,IntervalId HAVING countIf(ObservationId IN ({analyzed}))=0)"
    );
    let columns = vec![Column { name: "Intervals".into(), kind: "UInt64".into() }];
    let table = store.query.query(QueryRequest { text, parameters, columns, row_limit: 1, byte_limit }).await?;
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
