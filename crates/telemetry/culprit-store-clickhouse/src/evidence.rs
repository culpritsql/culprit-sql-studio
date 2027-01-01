//! Read-only ClickHouse queries adapt the shared proof reader without ingestion policy or transport.
use crate::{
    catalog::SchemaCatalog,
    client::{QueryRequest, QueryTransport},
    response::Column,
    schema::quote,
};
use async_trait::async_trait;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::{
    FleetResourceQuery, IncidentDiscoveryRequest, PublishedResourceQuery, WindowPartsQuery,
};
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub struct ClickHouseReadStore {
    catalog: Arc<SchemaCatalog>,
    query: Arc<dyn QueryTransport>,
}
impl ClickHouseReadStore {
    pub fn new(query: Arc<dyn QueryTransport>) -> Result<Self> {
        Ok(Self { catalog: Arc::new(SchemaCatalog::new()?), query })
    }
}
pub fn new(query: Arc<dyn QueryTransport>, indexes: Arc<ProjectionIndexes>) -> Result<EvidenceReader> {
    Ok(EvidenceReader::new(Arc::new(ClickHouseReadStore::new(query)?), indexes))
}
#[async_trait]
impl AnalyticalReadStore for ClickHouseReadStore {
    fn native_reads_settled(&self) -> bool {
        self.query.native_reads_settled()
    }
    fn destination(&self) -> &str {
        self.query.destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }
    fn logical_values(
        &self,
        stream: culprit_protocol::TelemetryStream,
        row: &[Value],
    ) -> Result<serde_json::Map<String, Value>> {
        self.catalog.get(stream)?.logical_values(row)
    }

    async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        resources::read(self, contract, request, byte_limit).await
    }
    async fn window_analyses(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_analyses::read(self, contract, request, byte_limit).await
    }
    async fn window_arrival(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_arrival::read(self, contract, request, byte_limit).await
    }
    async fn window_parts(
        &self,
        contract: &Contract,
        request: &WindowPartsQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        window_parts::read(self, contract, request, byte_limit).await
    }
    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        incidents::read(self, contract, request, byte_limit).await
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        fleet::read(self, contract, request, byte_limit).await
    }
    async fn audit_membership(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<usize> {
        let branches = self
            .catalog
            .schemas()
            .map(|(_, schema)| {
                format!(
                    "SELECT '{}' AS LandingTable, BatchId, RowOrdinal FROM {} WHERE RangeId={{range:String}}",
                    schema.table(),
                    quote(schema.table())
                )
            })
            .collect::<Vec<_>>();
        let mut choices = Vec::new();
        for batch in range.batches().iter().filter(|batch| batch.delivery_required) {
            let schema = self.catalog.get(batch.stream)?;
            choices.push(format!(
                "LandingTable='{}' AND BatchId='{}', toInt64({})",
                schema.table(),
                batch.batch_id,
                batch.rows.len()
            ));
        }
        let expected = if choices.is_empty() {
            "toInt64(-1)".into()
        } else {
            format!("multiIf({},toInt64(-1))", choices.join(","))
        };
        let text = format!(
            "SELECT countIf(RowOrdinal<=0 OR RowOrdinal>{expected}) AS InvalidRows FROM ({})",
            branches.join(" UNION ALL ")
        );
        let table = self
            .query
            .query(QueryRequest {
                text,
                parameters: range_parameter(range),
                columns: vec![Column { name: "InvalidRows".into(), kind: "UInt64".into() }],
                row_limit: 1,
                byte_limit,
            })
            .await?;
        if table.rows != vec![vec![json!(0)]] {
            return Err(invalid());
        }
        Ok(table.response_bytes)
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch_id: &str,
        after: usize,
        until: usize,
        byte_limit: usize,
    ) -> Result<AnalyticalReadPage> {
        let batch = range.batches().iter().find(|batch| batch.batch_id == batch_id).ok_or_else(invalid)?;
        let schema = self.catalog.get(batch.stream)?;
        let text = format!(
            "SELECT DISTINCT {} FROM {} WHERE RangeId={{range:String}} AND BatchId={{batch:String}} AND RowOrdinal>{{after:Int64}} AND RowOrdinal<={{until:Int64}} LIMIT {}",
            schema.verification_projection(),
            quote(schema.table()),
            until - after + 1
        );
        let mut parameters = range_parameter(range);
        parameters.extend([
            ("batch".into(), batch_id.into()),
            ("after".into(), after.to_string()),
            ("until".into(), until.to_string()),
        ]);
        let table = self
            .query
            .query(QueryRequest {
                text,
                parameters,
                columns: schema.verification_columns(),
                row_limit: until - after + 1,
                byte_limit,
            })
            .await?;
        Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
    }
    async fn publication_rows(&self, range: &dyn RangeProof, byte_limit: usize) -> Result<AnalyticalReadPage> {
        let schema = self.catalog.publication();
        let text = format!(
            "SELECT DISTINCT {} FROM {} WHERE RangeId={{range:String}} LIMIT 2",
            schema.verification_projection(),
            quote(schema.table())
        );
        let table = self
            .query
            .query(QueryRequest {
                text,
                parameters: range_parameter(range),
                columns: schema.verification_columns(),
                row_limit: 2,
                byte_limit,
            })
            .await?;
        Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
    }
}
fn range_parameter(range: &dyn RangeProof) -> BTreeMap<String, String> {
    BTreeMap::from([("range".into(), range.range_id().to_owned())])
}
/// The nanoseconds since 1970 that `fromUnixTimestamp64Nano` takes.
/// Adds a parameter for the asked database and for each of its servers, and lists them. Without a database there are none.
fn databases(request: &PublishedResourceQuery, parameters: &mut BTreeMap<String, String>) -> String {
    let named = request.selectors().enumerate().map(|(at, selector)| {
        let name = if at == 0 { "database".to_owned() } else { format!("server_{at}") };
        let parameter = format!("{{{name}:String}}");
        parameters.insert(name, selector.key().into());
        parameter
    });
    named.collect::<Vec<_>>().join(",")
}

fn nanos(value: &str) -> Result<String> {
    culprit_model::parse_utc_instant(value)
        .ok()
        .and_then(|at| at.timestamp_nanos_opt())
        .map(|value| value.to_string())
        .ok_or_else(invalid)
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

mod fleet;
mod incidents;
mod resources;
#[cfg(feature = "write")]
pub(crate) mod tables;
mod warnings;
mod window_analyses;
mod window_arrival;
mod window_parts;

#[cfg(test)]
mod tests {
    use crate::catalog::SchemaCatalog;
    use culprit_evidence::analytical::{RowProjection, envelope::Envelope, test_support::FixtureRecovery};
    use culprit_evidence::delivery::recovery::reopen;

    #[tokio::test]
    async fn physical_reader_accepts_a_typed_original_without_native_capture_types() {
        let catalog = SchemaCatalog::new().unwrap();
        let recovery = FixtureRecovery::new("fixture:test", &catalog).unwrap();
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let batch = &range.manifest().batches[0];
        let schema = catalog.get(batch.stream).unwrap();
        let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
        let input = envelope.input(1, &recovery.row).unwrap();
        let projected = schema.project(&input).unwrap();
        let ordinal = schema.columns().iter().position(|column| column.name == "RowOrdinal").unwrap();
        assert_eq!(projected[ordinal], serde_json::json!(1));
        assert!(envelope.input(2, &recovery.row).is_err());
    }
}
