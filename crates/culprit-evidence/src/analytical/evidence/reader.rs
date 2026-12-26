use super::decode;
use super::*;
use crate::{
    analytical::{
        ProjectionCatalog,
        indexes::{ExpectedRow, IndexKey, ProjectionIndexes},
        publication,
        read_store::{AnalyticalReadPage, AnalyticalReadStore},
    },
    delivery::{
        contract::Contract,
        evidence::BatchManifest,
        recovery::{CommittedRange, RecoveryRead},
    },
};
use culprit_model::Result;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_protocol::DecodedProjection as Decoded;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use culprit_protocol::{RetainedRecord, TelemetryStream, require_capture_owner};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

mod selected;

pub struct EvidenceReader {
    store: Arc<dyn AnalyticalReadStore>,
    indexes: Arc<ProjectionIndexes>,
}
impl<D: EvidenceDomain> EvidenceCapture<D> {
    fn selection(range: &CommittedRange<D>, families: &[EvidenceFamily]) -> Result<Self> {
        let manifest = range.manifest();
        Ok(Self {
            range_id: manifest.range_id.clone(),
            recovery_manifest_sha256: range.manifest_digest().into(),
            capture_manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
            source: manifest.source.clone(),
            capture: manifest.capture.clone(),
            reference_coverage: manifest.reference_coverage.clone(),
            captured_rows: manifest
                .batches
                .iter()
                .filter(|batch| families.iter().any(|family| family.stream() == batch.stream))
                .map(|batch| {
                    Ok((batch.stream, u32::try_from(batch.rows.len()).map_err(|_| locate_error!(capacity()))?))
                })
                .collect::<Result<_>>()?,
            collected_from: manifest.collected_from.clone(),
            collected_until: manifest.collected_until.clone(),
            families: families.to_vec(),
            records: vec![],
            gaps: vec![],
            metrics: CollectedEvidenceMetrics::default(),
        })
    }

    /// The current reader must reject the historical capture first. Keep its sealed input
    /// available to exercise independent rejection at the report and synthesis boundaries.
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analytical) fn rejected_original(
        range: &CommittedRange<D>,
        families: &[EvidenceFamily],
        refusal: &culprit_model::Error,
        expected: crate::analytical::test_support::retained::OriginalRefusal,
        payload: impl Fn(&str) -> Vec<u8>,
    ) -> Self {
        use crate::delivery::evidence::RowReceipt;
        use culprit_protocol::ExportedRecord;
        expected.check(refusal);
        let mut capture = Self::selection(range, families).unwrap();
        for batch in &range.manifest().batches {
            if !families.iter().any(|family| family.stream() == batch.stream) {
                continue;
            }
            let bytes = payload(&batch.object);
            assert_eq!(culprit_model::plan::digest(&bytes), batch.sha256);
            let mut rows = serde_json::Deserializer::from_slice(&bytes).into_iter::<ExportedRecord<D::Row>>();
            for expected in &batch.rows {
                let row = rows.next().unwrap().unwrap();
                let ordinal = expected.key.row_ordinal;
                assert_eq!(row.capture, capture.capture);
                assert_eq!(RowReceipt::from_export(&row, ordinal).unwrap(), *expected);
                capture.records.push(VerifiedEvidenceRecord {
                    batch_id: batch.batch_id.clone(),
                    row_ordinal: ordinal,
                    native_payload_sha256: expected.payload_digest.clone().into(),
                    row,
                });
            }
            assert!(rows.next().is_none());
        }
        capture
    }
}

impl EvidenceReader {
    pub fn native_reads_settled(&self) -> bool {
        self.store.native_reads_settled()
    }

    pub fn new(store: Arc<dyn AnalyticalReadStore>, indexes: Arc<ProjectionIndexes>) -> Self {
        Self { store, indexes }
    }

    /// A bounded warehouse search produces candidates only. Authentication uses read_capture afterwards.
    pub async fn incident_candidates(
        &self,
        contract: &Contract,
        request: &IncidentDiscoveryRequest,
        budget: EvidenceReadBudget,
    ) -> Result<IncidentDiscoveryPage> {
        let request = request.within_budget(budget)?;
        contract.validate()?;
        let (candidates, metrics) = self
            .read_candidates(
                contract,
                request.page_rows,
                budget,
                |byte_limit| self.store.incident_candidates(contract, &request, byte_limit),
                |_, row| {
                    let values = self.store.logical_values(TelemetryStream::DerivedIncidents, row)?;
                    super::incidents::IncidentCandidateHint::from_values(&values)
                },
            )
            .await?;
        super::incidents::page(&request, candidates, metrics)
    }

    /// Existing publication projection is the only discovery source. No identity from these rows is authoritative.
    pub async fn resource_candidates(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        budget: EvidenceReadBudget,
    ) -> Result<ResourceDiscoveryPage> {
        let request = request.within_budget(contract, budget)?;
        let (candidates, metrics) = self
            .read_candidates(
                contract,
                request.selection.page_rows,
                budget,
                |byte_limit| self.store.resource_candidates(contract, &request, byte_limit),
                |catalog, row| {
                    let values = catalog.publication().logical_values(row)?;
                    super::resources::PublishedResourceHint::from_values(contract, &request, &values)
                },
            )
            .await?;
        super::resources::page(contract, &request, candidates, metrics)
    }

    /// Which analyses answer the window of the request, the worst case first. The request asks for the analyses of one
    /// database, and its cursor names the last one that was read.
    pub async fn window_analyses(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        budget: EvidenceReadBudget,
    ) -> Result<super::window_analyses::WindowAnalyses> {
        let request = request.within_budget(contract, budget)?;
        let page_rows = request.selection.page_rows;
        let (rows, metrics) = self
            .read_candidates(
                contract,
                page_rows,
                budget,
                |byte_limit| self.store.window_analyses(contract, &request, byte_limit),
                |_, row| super::window_analyses::decode(row),
            )
            .await?;
        super::window_analyses::page(rows, page_rows, metrics)
    }

    /// How much of the window of the request has arrived. The answer comes from the warehouse and isn't authenticated, so it
    /// only says that an answer can be incomplete.
    pub async fn window_arrival(
        &self,
        contract: &Contract,
        request: &PublishedResourceQuery,
        budget: EvidenceReadBudget,
    ) -> Result<(super::WindowArrival, CollectedEvidenceMetrics)> {
        let request = request.within_budget(contract, budget)?;
        let (answers, metrics) = self
            .read_candidates(
                contract,
                0,
                budget,
                |byte_limit| self.store.window_arrival(contract, &request, byte_limit),
                |_, row| super::window_arrival::decode(row),
            )
            .await?;
        let [arrival]: [_; 1] = answers.try_into().map_err(|_| locate_error!(invalid()))?;
        Ok((arrival, metrics))
    }

    /// Which captures an answer about the window takes besides the query histories, the most useful ones first.
    pub async fn window_parts(
        &self,
        contract: &Contract,
        request: &super::WindowPartsQuery,
        budget: EvidenceReadBudget,
    ) -> Result<super::WindowParts> {
        request.validate(contract)?;
        budget.validate()?;
        let (range_ids, metrics) = self
            .read_candidates(
                contract,
                super::MAX_WINDOW_PARTS,
                budget,
                |byte_limit| self.store.window_parts(contract, request, byte_limit),
                |_, row| super::window_parts::decode(row),
            )
            .await?;
        super::window_parts::page(range_ids, metrics)
    }

    /// Bounded one-row-per-resource publication search; every returned candidate is authenticated via recovery proofs.
    pub async fn fleet_candidates(
        &self,
        contract: &Contract,
        request: &FleetResourceQuery,
        budget: EvidenceReadBudget,
    ) -> Result<FleetDiscoveryPage> {
        let request = request.within_budget(contract, budget)?;
        let (candidates, metrics) = self
            .read_candidates(
                contract,
                request.selection.page_rows,
                budget,
                |byte_limit| self.store.fleet_candidates(contract, &request, byte_limit),
                |catalog, row| {
                    let values = catalog.publication().logical_values(row)?;
                    request.hint_from_values(contract, &values)
                },
            )
            .await?;
        super::fleet::page(contract, &request, candidates, metrics)
    }

    async fn read_candidates<T, Fut>(
        &self,
        contract: &Contract,
        page_rows: u32,
        budget: EvidenceReadBudget,
        query: impl FnOnce(usize) -> Fut,
        mut decode: impl FnMut(&dyn ProjectionCatalog, &[Value]) -> Result<T>,
    ) -> Result<(Vec<T>, CollectedEvidenceMetrics)>
    where
        Fut: std::future::Future<Output = Result<AnalyticalReadPage>>,
    {
        if contract.destination() != self.store.destination() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let catalog = self.store.catalog();
        if contract.schema_digest() != catalog.digest() {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(budget.timeout_ms));
        let mut metrics = CollectedEvidenceMetrics::default();
        let mut state = ReadState::new(budget, &mut metrics);
        state.query()?;
        let reading = query(state.byte_limit()?);
        let rows = tokio::time::timeout_at(deadline, reading)
            .await
            .map_err(|_| locate_error!(CollectionStop::TimedOut.error()))??;
        state.response(&rows)?;
        if rows.rows.len() > page_rows as usize + 1 {
            return Err(locate_error!(invalid()));
        }
        state.metrics.pages = 1;
        state.metrics.returned_rows = u32::try_from(rows.rows.len()).map_err(|_| locate_error!(capacity()))?;
        let candidates = rows.rows.iter().map(|row| decode(catalog.as_ref(), row)).collect::<Result<Vec<_>>>()?;
        if tokio::time::Instant::now() >= deadline {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok((candidates, metrics))
    }

    pub async fn read_capture<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        families: &[EvidenceFamily],
        budget: EvidenceReadBudget,
        recovery: Option<&dyn RecoveryRead<D>>,
    ) -> Result<EvidenceCapture<D>> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(budget.timeout_ms));
        budget.validate()?;
        if budget.recovery_payloads.is_some() {
            let recovery = recovery.ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
            if recovery.id() != range.store_id() {
                return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
            }
        }
        let catalog = self.admit(range)?;
        if !EvidenceFamily::valid_selection(families) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let rows = range
            .manifest()
            .batches
            .iter()
            .filter(|batch| families.iter().any(|family| family.stream() == batch.stream))
            .try_fold(0usize, |count, batch| {
                count.checked_add(batch.rows.len()).ok_or_else(|| locate_error!(capacity()))
            })?;
        if rows > budget.max_rows as usize {
            return Err(locate_error!(capacity()));
        }
        let mut capture = tokio::time::timeout_at(deadline, self.read(range, families, budget, catalog, recovery))
            .await
            .map_err(|_| locate_error!(CollectionStop::TimedOut.error()))??;
        capture.metrics.selected_rows = u32::try_from(rows).map_err(|_| locate_error!(capacity()))?;
        // Timeout polls its inner future first. A synchronous parse/validation overrun must not return success
        // merely because the inner future completed before the timer received another poll.
        if tokio::time::Instant::now() >= deadline {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok(capture)
    }

    async fn read<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        families: &[EvidenceFamily],
        budget: EvidenceReadBudget,
        catalog: Arc<dyn ProjectionCatalog>,
        recovery: Option<&dyn RecoveryRead<D>>,
    ) -> Result<EvidenceCapture<D>> {
        let manifest = range.manifest();
        let mut capture = EvidenceCapture::selection(range, families)?;
        let mut state = ReadState::new(budget, &mut capture.metrics);
        if !self.publication_matches(range, catalog.as_ref(), &mut state).await? {
            capture.gaps.push(unpublished());
            return Ok(capture);
        }
        state.query()?;
        let audit_bytes = self.store.audit_membership(range, state.byte_limit()?).await?;
        state.wire_response(audit_bytes)?;
        for family in families {
            let batches = manifest
                .batches
                .iter()
                .filter(|batch| batch.delivery_required && batch.stream == family.stream())
                .collect::<Vec<_>>();
            if batches.is_empty() {
                capture.gaps.push(EvidenceGap {
                    stream: Some(family.stream()),
                    batch_id: None,
                    row_ordinal: None,
                    reason: EvidenceGapReason::FamilyNotCaptured,
                });
            }
            for batch in batches {
                self.batch(
                    range,
                    batch,
                    catalog.as_ref(),
                    &mut state,
                    BatchSelection::All,
                    ReadRows { records: &mut capture.records, gaps: &mut capture.gaps },
                )
                .await?;
            }
        }
        if let Some(budget) = budget.recovery_payloads {
            let recovery = recovery.ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
            super::hydration::restore(
                range,
                recovery,
                budget,
                &mut capture.records,
                &mut capture.gaps,
                &mut capture.metrics,
            )
            .await?;
        }
        capture
            .records
            .sort_by(|left, right| (&left.batch_id, left.row_ordinal).cmp(&(&right.batch_id, right.row_ordinal)));
        Ok(capture)
    }

    /// Reads the authenticated completion metadata only. No native row, membership audit, projection proof or SQL/
    /// plan recovery object is opened, including when the caller's general budget permits payload recovery.
    pub async fn read_metadata<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        budget: EvidenceReadBudget,
    ) -> Result<EvidenceCaptureMetadata<D>> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(budget.timeout_ms));
        budget.validate()?;
        let catalog = self.admit(range)?;
        let metadata = tokio::time::timeout_at(deadline, self.metadata(range, budget, catalog))
            .await
            .map_err(|_| locate_error!(CollectionStop::TimedOut.error()))??;
        if tokio::time::Instant::now() >= deadline {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok(metadata)
    }

    fn admit<D: EvidenceDomain>(&self, range: &CommittedRange<D>) -> Result<Arc<dyn ProjectionCatalog>> {
        range.manifest().validate()?;
        let source = &range.manifest().source;
        require_capture_owner(source, &D::Row::source_owner(source))?;
        let catalog = self.store.catalog();
        if range.manifest().contract.destination() != self.store.destination() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        if range.manifest().contract.schema_digest() != catalog.digest() {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        Ok(catalog)
    }

    async fn metadata<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        budget: EvidenceReadBudget,
        catalog: Arc<dyn ProjectionCatalog>,
    ) -> Result<EvidenceCaptureMetadata<D>> {
        let manifest = range.manifest();
        let mut metadata = EvidenceCaptureMetadata {
            range_id: manifest.range_id.clone(),
            recovery_manifest_sha256: range.manifest_digest().into(),
            capture_manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
            source: manifest.source.clone(),
            capture: manifest.capture.clone(),
            collected_from: manifest.collected_from.clone(),
            collected_until: manifest.collected_until.clone(),
            source_queries: manifest.source_queries,
            source_read_metrics: manifest.read_metrics.clone(),
            gaps: vec![],
            metrics: CollectedEvidenceMetrics::default(),
        };
        let mut state = ReadState::new(budget, &mut metadata.metrics);
        if !self.publication_matches(range, catalog.as_ref(), &mut state).await? {
            metadata.gaps.push(unpublished());
        }
        Ok(metadata)
    }

    async fn publication_matches<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        catalog: &dyn ProjectionCatalog,
        state: &mut ReadState<'_>,
    ) -> Result<bool> {
        let expected =
            publication::ExpectedPublication::new(catalog.publication(), &publication::input(catalog, range)?)?;
        state.query()?;
        let publications = self.store.publication_rows(range, state.byte_limit()?).await?;
        state.response(&publications)?;
        expected.is_visible(&publications.rows)
    }

    async fn batch<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        batch: &BatchManifest,
        catalog: &dyn ProjectionCatalog,
        state: &mut ReadState<'_>,
        selection: BatchSelection<'_>,
        rows: ReadRows<'_, D::Row>,
    ) -> Result<()> {
        if batch.rows.is_empty() {
            return Ok(());
        }
        let schema = catalog.schema(batch.stream)?;
        let key = IndexKey::for_batch(range, &batch.batch_id, schema.digest())?;
        state.proof(key.encoded_bytes())?;
        let expected = match self.indexes.read(&key).await {
            Ok(expected) => expected,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                rows.gaps.push(gap(batch, None, EvidenceGapReason::ProjectionProofUnavailable));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let ordinal_column = schema
            .columns()
            .iter()
            .position(|column| column.name == "RowOrdinal")
            .ok_or_else(|| locate_error!(invalid()))?;
        let mut after = 0;
        while let Some(start) = selection.next_after(after, expected.len())? {
            after = start;
            let until = selection.page_until(after, state.page_end(&expected, after)?)?;
            state.query()?;
            state.metrics.pages += 1;
            let page = self.store.rows(range, &batch.batch_id, after, until, state.byte_limit()?).await?;
            if page.rows.len() > until - after + 1 {
                return Err(locate_error!(invalid()));
            }
            state.response(&page)?;
            state.metrics.returned_rows = state
                .metrics
                .returned_rows
                .checked_add(page.rows.len() as u32)
                .ok_or_else(|| locate_error!(capacity()))?;
            let mut seen = BTreeSet::new();
            for row in page.rows {
                let ordinal = row
                    .get(ordinal_column)
                    .and_then(Value::as_u64)
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|ordinal| *ordinal > after && *ordinal <= until)
                    .ok_or_else(|| locate_error!(invalid()))?;
                if schema.returned_digest(&row)? != expected[ordinal - 1].digest {
                    return Err(locate_error!(invalid()));
                }
                if !seen.insert(ordinal) {
                    continue;
                }
                let values = self.store.logical_values(batch.stream, &row)?;
                let expansion = crate::analytical::payloads::expanded_bytes(batch.stream, &values)?;
                if expansion > 0 {
                    state.reserve_expansion(expansion)?;
                    // A small page can expand into many large plans. Recheck cancellation between bodies.
                    tokio::task::yield_now().await;
                }
                match decode::record::<D>(range, batch.stream, &values, &batch.rows[ordinal - 1])? {
                    Decoded::Record(row) => rows.records.push(VerifiedEvidenceRecord {
                        batch_id: batch.batch_id.clone(),
                        row_ordinal: ordinal as u32,
                        native_payload_sha256: batch.rows[ordinal - 1].payload_digest.clone().into(),
                        row: *row,
                    }),
                    Decoded::Unavailable(reason) => rows.gaps.push(gap(batch, Some(ordinal), reason)),
                }
            }
            for ordinal in after + 1..=until {
                if !seen.contains(&ordinal) {
                    rows.gaps.push(gap(batch, Some(ordinal), EvidenceGapReason::MissingRows));
                }
            }
            after = until;
        }
        Ok(())
    }
}

struct ReadRows<'a, Row: culprit_protocol::RetainedRecord> {
    records: &'a mut Vec<VerifiedEvidenceRecord<Row>>,
    gaps: &'a mut Vec<EvidenceGap>,
}
#[derive(Clone, Copy)]
enum BatchSelection<'a> {
    All,
    Ordinals(&'a BTreeSet<usize>),
}
impl BatchSelection<'_> {
    fn next_after(self, after: usize, total: usize) -> Result<Option<usize>> {
        match self {
            Self::All => Ok((after < total).then_some(after)),
            Self::Ordinals(wanted) => wanted
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                .next()
                .map(|ordinal| ordinal.checked_sub(1).ok_or_else(|| locate_error!(invalid())))
                .transpose(),
        }
    }
    fn page_until(self, after: usize, maximum: usize) -> Result<usize> {
        match self {
            Self::All => Ok(maximum),
            Self::Ordinals(wanted) => {
                let mut until = after;
                for &ordinal in wanted.range(after + 1..=maximum) {
                    if ordinal != until + 1 {
                        break;
                    }
                    until = ordinal;
                }
                if until == after {
                    return Err(locate_error!(capacity()));
                }
                Ok(until)
            }
        }
    }
}

struct ReadState<'a> {
    budget: EvidenceReadBudget,
    metrics: &'a mut CollectedEvidenceMetrics,
}
impl<'a> ReadState<'a> {
    fn new(budget: EvidenceReadBudget, metrics: &'a mut CollectedEvidenceMetrics) -> Self {
        Self { budget, metrics }
    }
    fn reserve_expansion(&mut self, bytes: u64) -> Result<()> {
        self.metrics.expanded_bytes = self
            .metrics
            .expanded_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.budget.max_bytes)
            .ok_or_else(|| locate_error!(capacity()))?;
        Ok(())
    }
    fn query(&mut self) -> Result<()> {
        self.metrics.queries = self
            .metrics
            .queries
            .checked_add(1)
            .filter(|count| *count <= self.budget.max_queries)
            .ok_or_else(|| locate_error!(capacity()))?;
        Ok(())
    }
    fn byte_limit(&self) -> Result<usize> {
        self.budget
            .max_bytes
            .checked_sub(self.metrics.response_bytes)
            .map(|remaining| remaining.min(u64::from(self.budget.page_bytes)) as usize)
            .filter(|remaining| *remaining > 0)
            .ok_or_else(|| locate_error!(capacity()))
    }
    fn response(&mut self, page: &AnalyticalReadPage) -> Result<()> {
        super::response_bytes::count(&page.rows, self.byte_limit()?)?;
        self.wire_response(page.response_bytes)
    }
    fn wire_response(&mut self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Err(locate_error!(invalid()));
        }
        if bytes > self.byte_limit()? {
            return Err(locate_error!(capacity()));
        }
        self.metrics.response_bytes =
            self.metrics.response_bytes.checked_add(bytes as u64).ok_or_else(|| locate_error!(capacity()))?;
        Ok(())
    }
    fn proof(&mut self, bytes: usize) -> Result<()> {
        self.metrics.proof_bytes = self
            .metrics
            .proof_bytes
            .checked_add(bytes as u64)
            .filter(|count| *count <= self.budget.max_proof_bytes)
            .ok_or_else(|| locate_error!(capacity()))?;
        Ok(())
    }
    fn page_end(&self, expected: &[ExpectedRow], after: usize) -> Result<usize> {
        let mut bytes = 0u64;
        let mut until = after;
        for row in expected.iter().skip(after).take(self.budget.page_rows as usize) {
            if bytes + u64::from(row.response_bytes) > self.byte_limit()? as u64 {
                break;
            }
            bytes += u64::from(row.response_bytes);
            until += 1;
        }
        if until == after {
            return Err(locate_error!(capacity()));
        }
        Ok(until)
    }
}
fn gap(batch: &BatchManifest, ordinal: Option<usize>, reason: EvidenceGapReason) -> EvidenceGap {
    EvidenceGap {
        stream: Some(batch.stream),
        batch_id: Some(batch.batch_id.clone()),
        row_ordinal: ordinal.map(|value| value as u32),
        reason,
    }
}
fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

fn unpublished() -> EvidenceGap {
    EvidenceGap { stream: None, batch_id: None, row_ordinal: None, reason: EvidenceGapReason::NotPublished }
}
