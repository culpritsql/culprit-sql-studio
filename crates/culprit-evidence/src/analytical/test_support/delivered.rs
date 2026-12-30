//! A warehouse in memory with everything that a collector delivered. It finds, orders and cuts as the real ones do, so a
//! test can ask it through the product's own read.
use super::{Blobs, JsonProjection, read_only::physical_values};
use crate::analytical::{
    ProjectionCatalog, RowProjection,
    catalog::PhysicalCatalog,
    envelope::Envelope,
    evidence::{
        EvidenceDomain, EvidenceReader, FleetResourceQuery, IncidentCandidateSelection, IncidentDiscoveryRequest,
        PublishedResourceClock, PublishedResourceQuery, WindowPartsQuery,
    },
    indexes::{ExpectedRow, IndexKey, ProjectionIndexWriter},
    projection, publication,
    read_store::{AnalyticalReadPage, AnalyticalReadStore},
};
use crate::delivery::{
    contract::Contract,
    recovery::{CommittedRange, RangeProof, RecoveryRead, TypedRecoveryRecords},
};
use async_trait::async_trait;
use culprit_model::{Result, parse_utc_instant};
use culprit_protocol::{ExportedRecord, PublishedResourcePosition, PublishedResourceWindow, TelemetryStream};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, sync::Arc};

type Values = Map<String, Value>;

pub struct DeliveredRows {
    destination: String,
    catalog: Arc<ContractCatalog>,
    indexes: ProjectionIndexWriter,
    /// By batch.
    rows: BTreeMap<String, Vec<Vec<Value>>>,
    /// By range.
    publications: BTreeMap<String, Vec<Value>>,
    incidents: Vec<Vec<Value>>,
}

impl DeliveredRows {
    pub fn new(contract: &Contract) -> Self {
        let json = PhysicalCatalog::new().unwrap();
        Self {
            destination: contract.destination().into(),
            catalog: Arc::new(ContractCatalog { json, digest: contract.schema_digest().into() }),
            indexes: ProjectionIndexWriter::new(Arc::new(Blobs::default())),
            rows: BTreeMap::new(),
            publications: BTreeMap::new(),
            incidents: vec![],
        }
    }

    /// The archive's own objects, projected the way that the delivery does it.
    pub async fn add<D: EvidenceDomain>(&mut self, range: &CommittedRange<D>, archive: &dyn RecoveryRead<D>) {
        let catalog = self.catalog.clone();
        for batch in range.manifest().batches.iter().filter(|batch| batch.delivery_required) {
            let schema = catalog.schema(batch.stream).unwrap();
            let envelope = Envelope::committed(range, &batch.batch_id).unwrap();
            let (mut rows, mut expected) = (vec![], vec![]);
            let mut records = TypedRecoveryRecords::<ExportedRecord<D::Row>>::open(archive, batch).await.unwrap();
            while let Some(record) = records.next().await.unwrap() {
                let row = schema.project(&envelope.input(rows.len() + 1, &record).unwrap()).unwrap();
                let bytes = schema.encode(&row).unwrap().len();
                expected.push(ExpectedRow::new(projection::digest(&row).unwrap(), bytes).unwrap());
                rows.push(physical_values(schema, &row));
            }
            let key = IndexKey::for_batch(range, &batch.batch_id, schema.digest()).unwrap();
            self.indexes.put(&key, &expected).await.unwrap();
            if batch.stream == TelemetryStream::DerivedIncidents {
                self.incidents.extend(rows.iter().cloned());
            }
            self.rows.insert(batch.batch_id.clone(), rows);
        }
        let schema = catalog.publication();
        let published = schema.project(&publication::input(catalog.as_ref(), range).unwrap()).unwrap();
        self.publications.insert(range.manifest().range_id.clone(), physical_values(schema, &published));
    }

    /// Change a stored value after publication, leaving the original and its projection proof intact.
    #[cfg(test)]
    pub(crate) fn replace_value(
        &mut self,
        batch: &crate::delivery::evidence::BatchManifest,
        position: usize,
        column: &str,
        value: Value,
    ) {
        let schema = self.catalog.schema(batch.stream).unwrap();
        let column = schema.columns().iter().position(|field| field.name == column).unwrap();
        self.rows.get_mut(&batch.batch_id).unwrap()[position][column] = value;
    }

    pub fn into_reader(self) -> EvidenceReader {
        let indexes = self.indexes.reader();
        EvidenceReader::new(Arc::new(self), indexes)
    }

    /// The publications that a request may see, whatever window it asks for.
    fn published(&self, contract: &Contract, request: &PublishedResourceQuery) -> Vec<(&Vec<Value>, Values)> {
        let contract = contract.id().unwrap();
        let publications = self.publications.values().map(|row| (row, self.published_values(row)));
        let of_the_request = publications.filter(|(_, values)| {
            values["ContractId"] == json!(contract)
                && values["RecoveryStoreId"] == json!(request.recovery_store_id)
                && match request.database {
                    Some(_) => request.selectors().any(|own| values["DatabaseSelector"] == json!(own.key())),
                    None => values["ResourceKind"] == json!("database"),
                }
        });
        of_the_request.collect()
    }

    fn published_values(&self, row: &[Value]) -> Values {
        self.catalog.publication().logical_values(row).unwrap()
    }
}

#[async_trait]
impl AnalyticalReadStore for DeliveredRows {
    fn destination(&self) -> &str {
        &self.destination
    }

    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.catalog.clone()
    }

    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Values> {
        self.catalog.schema(stream)?.logical_values(row)
    }

    async fn audit_membership(&self, _: &dyn RangeProof, _: usize) -> Result<usize> {
        Ok(2)
    }

    async fn rows(
        &self,
        _: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        Ok(page(self.rows[batch][after..until].to_vec()))
    }

    async fn publication_rows(&self, range: &dyn RangeProof, _: usize) -> Result<AnalyticalReadPage> {
        Ok(page(self.publications.get(range.range_id()).cloned().into_iter().collect()))
    }

    async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        let mut cutoff = request.selection.clone();
        cutoff.window = None;
        let mut found = self.published(contract, request);
        found.retain(|(_, values)| {
            let collected = (string(values, "CollectedFrom"), string(values, "CollectedUntil"));
            let is_inside = match (&request.selection.window, request.clock) {
                (Some(window), PublishedResourceClock::NativeWindowCandidates) => {
                    interval(values).is_none_or(|interval| touch(&interval, window))
                }
                (None, _) | (Some(_), PublishedResourceClock::Acquisition) => {
                    request.selection.accepts_acquisition(collected.0, collected.1)
                }
            };
            is_inside
                && cutoff.accepts_acquisition(collected.0, collected.1)
                && request.content.accepts_publication(values)
                && request.selection.after.as_ref().is_none_or(|cursor| position(values) > cursor.position)
        });
        found.sort_by_key(|(_, values)| position(values));
        Ok(page(found.into_iter().take(request.selection.page_rows as usize + 1).map(|(row, _)| row.clone()).collect()))
    }

    async fn window_analyses(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        let published: Vec<_> = self.published(contract, request).into_iter().map(|(_, values)| values).collect();
        let rows = |batch: &str, stream: TelemetryStream| {
            let schema = self.catalog.schema(stream).unwrap();
            let rows = self.rows.get(batch).into_iter().flatten();
            rows.map(|row| schema.logical_values(row).unwrap()).collect()
        };
        Ok(super::window_analyses(&published, rows, request))
    }

    async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        let contract = contract.id()?;
        let publications = self.publications.values().map(|row| (row, self.published_values(row)));
        let of_the_contract = publications.filter(|(_, values)| values["ContractId"] == json!(contract));
        Ok(super::fleet_candidates(of_the_contract, request))
    }

    async fn window_arrival(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        let published: Vec<_> = self.published(contract, request).into_iter().map(|(_, values)| values).collect();
        Ok(super::window_arrival(&published, request))
    }

    async fn window_parts(
        &self,
        contract: &Contract,
        request: &WindowPartsQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate(contract)?;
        let published = self.published(contract, &request.window).into_iter().map(|(_, values)| values);
        Ok(super::window_parts(&published.collect::<Vec<_>>(), request))
    }

    async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        request.validate()?;
        let contract = contract.id()?;
        let at = |text: &str| parse_utc_instant(text).unwrap();
        let known = self.incidents.iter().map(|row| {
            (row, self.catalog.schema(TelemetryStream::DerivedIncidents).unwrap().logical_values(row).unwrap())
        });
        let mut found: Vec<_> = known
            .filter(|(_, values)| {
                let time = |column: &str| values[column].as_str().map(at);
                let is_selected = match &request.selection {
                    IncidentCandidateSelection::Around { from, until, .. } => {
                        let (from, until) = (at(from), at(until));
                        let touches = |start: &str, end: &str| {
                            time(start).zip(time(end)).is_some_and(|(start, end)| start < until && end >= from)
                        };
                        touches("OriginalObservedFrom", "OriginalObservedUntil")
                            || touches("OriginalIntervalFrom", "OriginalIntervalUntil")
                            || time("RecordedAt").is_some_and(|recorded| recorded >= from && recorded < until)
                    }
                    IncidentCandidateSelection::Episode { episode_id, controller_version, .. } => {
                        values["EpisodeId"] == json!(episode_id)
                            && values["ControllerVersion"] == json!(controller_version)
                    }
                };
                is_selected
                    && values["ContractId"] == json!(contract)
                    && values["DatabaseSelector"] == json!(request.selection.database().key())
                    && time("RecordedAt").is_some_and(|recorded| recorded <= at(&request.recorded_before))
                    && request.after.as_ref().is_none_or(|cursor| {
                        let last = &cursor.position;
                        let revision = last.revision.to_string();
                        incident_position(values)
                            > (
                                last.episode_id.clone(),
                                last.controller_version.into(),
                                (revision.len(), revision),
                                (last.range_id.clone(), last.batch_id.clone(), last.row_ordinal.into()),
                            )
                    })
            })
            .collect();
        found.sort_by_key(|(_, values)| incident_position(values));
        Ok(page(found.into_iter().take(request.page_rows as usize + 1).map(|(row, _)| row.clone()).collect()))
    }
}

/// The tables as JSON, under the digest that the collector's contract names for the tables of the real warehouse.
struct ContractCatalog {
    json: PhysicalCatalog<JsonProjection>,
    digest: String,
}

impl ProjectionCatalog for ContractCatalog {
    fn digest(&self) -> &str {
        &self.digest
    }
    fn schema(&self, stream: TelemetryStream) -> Result<&dyn RowProjection> {
        ProjectionCatalog::schema(&self.json, stream)
    }
    fn streams(&self) -> Vec<(TelemetryStream, &dyn RowProjection)> {
        ProjectionCatalog::streams(&self.json)
    }
    fn publication(&self) -> &dyn RowProjection {
        ProjectionCatalog::publication(&self.json)
    }
}

type IncidentPosition = (String, u64, (usize, String), (String, String, u64));

fn incident_position(values: &Values) -> IncidentPosition {
    let text = |column: &str| string(values, column).to_owned();
    let number = |column: &str| values[column].as_u64().unwrap();
    let revision = text("Revision");
    (
        text("EpisodeId"),
        number("ControllerVersion"),
        (revision.len(), revision),
        (text("RangeId"), text("BatchId"), number("RowOrdinal")),
    )
}

fn position(values: &Values) -> PublishedResourcePosition {
    let text = |column: &str| string(values, column).to_owned();
    PublishedResourcePosition {
        resource_id: text("ResourceId"),
        source_id: text("SourceId"),
        range_id: text("RangeId"),
    }
}

fn interval(values: &Values) -> Option<PublishedResourceWindow> {
    let time = |column: &str| values[column].as_str().map(str::to_owned);
    Some(PublishedResourceWindow { from: time("IntervalFrom")?, until: time("IntervalUntil")? })
}

fn touch(interval: &PublishedResourceWindow, window: &PublishedResourceWindow) -> bool {
    let at = |text: &str| parse_utc_instant(text).unwrap();
    at(&interval.from) <= at(&window.until) && at(&interval.until) >= at(&window.from)
}

fn string<'a>(values: &'a Values, column: &str) -> &'a str {
    values[column].as_str().unwrap()
}

fn page(rows: Vec<Vec<Value>>) -> AnalyticalReadPage {
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}
