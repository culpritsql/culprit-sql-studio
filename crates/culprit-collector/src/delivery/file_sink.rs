//! Persistent local analytical test destination. Network, cloud ingestion and cloud capacity need separate validation.
use super::sink::*;
use crate::failure::{io_failure, io_failure_at, journal_failure};
use crate::{blocking_state::BlockingState, durable_fs};
use async_trait::async_trait;
use culprit_evidence::analytical::evidence::EvidenceDomain;
use culprit_evidence::delivery::contract::*;
use culprit_evidence::delivery::evidence::*;
use culprit_evidence::delivery::range::RangeDomain;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::{CommittedRange, RecoveryRead, TypedRecoveryRecords};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::ExportedRecord;
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Arc};
fn storage() -> culprit_model::Error {
    DeliveryProblem::Storage.error()
}
fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

pub struct FileTelemetrySink<D: EvidenceDomain> {
    contract: Contract,
    recovery: Arc<dyn RecoveryRead<D>>,
    warehouse: BlockingState<Warehouse>,
}
impl<D: EvidenceDomain> FileTelemetrySink<D> {
    pub fn create(root: &Path, contract: Contract, recovery: Arc<dyn RecoveryRead<D>>) -> Result<Self> {
        contract.validate()?;
        durable_fs::create_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        let path = root.join(crate::journal_open::FILE_SINK_JOURNAL_FILENAME);
        durable_fs::create_file(&path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let journal = Connection::open(path)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        configure(&journal)?;
        journal
            .execute_batch(
                "CREATE TABLE identity(contract TEXT NOT NULL);
          CREATE TABLE submissions(attempt TEXT NOT NULL,batch TEXT NOT NULL,range_id TEXT NOT NULL,PRIMARY KEY(attempt,batch));
          CREATE TABLE landing(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,range_id TEXT NOT NULL,receipt TEXT NOT NULL);
          CREATE TABLE publications(range_id TEXT PRIMARY KEY,manifest_sha TEXT NOT NULL,receipts_sha TEXT NOT NULL);
          CREATE INDEX landing_range ON landing(range_id,ordinal);",
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        journal
            .execute(
                "INSERT INTO identity VALUES(?1)",
                [serde_json::to_string(&contract).map_err(|_| locate_error!(storage()))?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        durable_fs::sync_directory(root).map_err(|io| io_failure_at(locate_error!(storage()), &io, root))?;
        Ok(Self {
            contract,
            recovery,
            warehouse: BlockingState::new(Warehouse { journal }, || locate_error!(DeliveryProblem::Storage.error())),
        })
    }
    pub fn open(root: &Path, contract: Contract, recovery: Arc<dyn RecoveryRead<D>>) -> Result<Self> {
        contract.validate()?;
        let path = root.join(crate::journal_open::FILE_SINK_JOURNAL_FILENAME);
        durable_fs::regular_file(&path).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
        let journal = Connection::open(path)
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        configure(&journal)?;
        let value: String = journal
            .query_row("SELECT contract FROM identity", [], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if serde_json::from_str::<Contract>(&value).map_err(|_| locate_error!(integrity()))? != contract {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(Self {
            contract,
            recovery,
            warehouse: BlockingState::new(Warehouse { journal }, || locate_error!(DeliveryProblem::Storage.error())),
        })
    }
    pub async fn physical_rows(&self, range_id: &str) -> Result<u64> {
        self.warehouse
            .run(|| {
                let id = range_id.to_owned();
                move |warehouse: &mut Warehouse| warehouse.physical_rows(&id)
            })
            .await
    }
}
fn configure(journal: &Connection) -> Result<()> {
    journal
        .execute_batch(
            "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA trusted_schema=OFF;PRAGMA max_page_count=524288;",
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
#[async_trait]
impl<D: EvidenceDomain> TelemetrySink<D> for FileTelemetrySink<D> {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        if contract != &self.contract {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "delivery.file_sink.contract.matches"
            ));
        }
        Ok(())
    }
    async fn dispatch(
        &self,
        range: &CommittedRange<D>,
        attempt: &DeliveryAttempt,
        batch_id: &str,
    ) -> Result<Submission> {
        self.validate_contract(&range.manifest().contract).await?;
        if range.store_id() != self.recovery.id() {
            return Err(locate_error!(integrity(), "delivery.file_sink.dispatch.recovery_store_matches"));
        }
        if !bounded_id(&attempt.id) || attempt.ordinal == 0 {
            return Err(locate_error!(integrity(), "delivery.file_sink.dispatch.attempt_shape"));
        }
        let access = self.warehouse.acquire().await;
        let mut receipts = Vec::new();
        let batch = range
            .manifest()
            .batches
            .iter()
            .find(|batch| batch.batch_id == batch_id && batch.delivery_required)
            .ok_or_else(|| locate_error!(integrity(), "delivery.file_sink.dispatch.batch_exists"))?;
        let mut records = TypedRecoveryRecords::<ExportedRecord<D::Row>>::open(self.recovery.as_ref(), batch).await?;
        while let Some(row) = records.next().await? {
            let receipt =
                batch.validate_row(&range.manifest().source, &range.manifest().capture, receipts.len() + 1, &row)?;
            receipts.push(receipt);
            if receipts.len() > MAX_RANGE_RECORDS {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
        }
        if receipts != batch.rows {
            return Err(locate_error!(integrity(), "delivery.file_sink.dispatch.receipts_match"));
        }
        let range = range.clone();
        let attempt = attempt.clone();
        let batch_id = batch_id.to_owned();
        access.run(move |warehouse: &mut Warehouse| warehouse.dispatch(&range, &attempt, &batch_id, receipts)).await
    }
    async fn receipts(&self, range: &CommittedRange<D>, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage> {
        self.warehouse
            .run(|| {
                let range = range.clone();
                let cursor = cursor.map(str::to_owned);
                move |warehouse: &mut Warehouse| warehouse.receipts(&range, cursor.as_deref(), page_rows)
            })
            .await
    }
    async fn publish(&self, range: &VerifiedRange<D>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.validate_contract(&range.committed().manifest().contract).await?;
        self.warehouse
            .run(|| {
                let range = range.clone();
                let attempt = attempt.clone();
                move |warehouse: &mut Warehouse| warehouse.publish(&range, &attempt)
            })
            .await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange<D>) -> Result<bool> {
        self.warehouse
            .run(|| {
                let publication = publication.clone();
                let range = range.clone();
                move |warehouse: &mut Warehouse| warehouse.publication_visible(&publication, &range)
            })
            .await
    }
    async fn poll_updates(&self, cursor: Option<&str>, limit: u32) -> Result<DeliveryUpdates> {
        if limit == 0 || limit > 128 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(DeliveryUpdates { updates: vec![], next_cursor: cursor.unwrap_or("0").into(), expired: false })
    }
}

struct Warehouse {
    journal: Connection,
}
impl Warehouse {
    fn physical_rows(&self, range_id: &str) -> Result<u64> {
        let count: i64 = self
            .journal
            .query_row("SELECT count(*) FROM landing WHERE range_id=?1", [range_id], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        count.try_into().map_err(|_| locate_error!(integrity()))
    }
    fn dispatch<D: RangeDomain>(
        &mut self,
        range: &CommittedRange<D>,
        attempt: &DeliveryAttempt,
        batch_id: &str,
        receipts: Vec<RowReceipt>,
    ) -> Result<Submission> {
        let journal = &mut self.journal;
        let tx =
            journal.transaction().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT range_id FROM submissions WHERE attempt=?1 AND batch=?2",
                params![attempt.id, batch_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if let Some(existing) = existing {
            if existing != range.manifest().range_id {
                return Err(locate_error!(integrity(), "delivery.file_sink.dispatch.attempt_range_matches"));
            }
            return Ok(Submission::Accepted);
        }
        for receipt in receipts {
            tx.execute(
                "INSERT INTO landing(range_id,receipt) VALUES(?1,?2)",
                params![
                    range.manifest().range_id,
                    serde_json::to_string(&receipt).map_err(|_| locate_error!(storage()))?
                ],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        tx.execute(
            "INSERT INTO submissions VALUES(?1,?2,?3)",
            params![attempt.id, batch_id, range.manifest().range_id],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(Submission::Accepted)
    }
    fn receipts<D: RangeDomain>(
        &self,
        range: &CommittedRange<D>,
        cursor: Option<&str>,
        page_rows: u32,
    ) -> Result<ReceiptPage> {
        if page_rows == 0 || page_rows > 10_000 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let after = cursor
            .map(|value| {
                value
                    .parse::<i64>()
                    .map_err(|_| locate_error!(integrity(), "delivery.file_sink.receipts.cursor_integer"))
            })
            .transpose()?
            .unwrap_or(0);
        if after < 0 {
            return Err(locate_error!(integrity(), "delivery.file_sink.receipts.cursor_nonnegative"));
        }
        let journal = &self.journal;
        let mut statement = journal
            .prepare("SELECT ordinal,receipt FROM landing WHERE range_id=?1 AND ordinal>?2 ORDER BY ordinal LIMIT ?3")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut selected = statement
            .query(params![range.manifest().range_id, after, page_rows + 1])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = Vec::new();
        let mut last = after;
        let mut next = None;
        while let Some(row) =
            selected.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            if rows.len() == page_rows as usize {
                next = Some(last.to_string());
                break;
            }
            last = row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let json: String =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            rows.push(
                serde_json::from_str(&json)
                    .map_err(|_| locate_error!(integrity(), "delivery.file_sink.receipts.row_decodes"))?,
            );
        }
        Ok(ReceiptPage { rows, next_cursor: next, complete: true })
    }
    fn publish<D: RangeDomain>(&self, range: &VerifiedRange<D>, attempt: &DeliveryAttempt) -> Result<Publication> {
        let committed = range.committed();
        if !bounded_id(&attempt.id) || attempt.ordinal == 0 {
            return Err(locate_error!(integrity(), "delivery.file_sink.publish.attempt_shape"));
        }
        let journal = &self.journal;
        journal
            .execute(
                "INSERT OR IGNORE INTO publications VALUES(?1,?2,?3)",
                params![committed.manifest().range_id, committed.manifest_digest(), range.receipts_digest()],
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let (sha, receipts): (String, String) = journal
            .query_row(
                "SELECT manifest_sha,receipts_sha FROM publications WHERE range_id=?1",
                [&committed.manifest().range_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if sha != committed.manifest_digest() || receipts != range.receipts_digest() {
            return Err(locate_error!(integrity(), "delivery.file_sink.publish.committed_digests_match"));
        }
        Ok(Publication { range_id: committed.manifest().range_id.clone(), manifest_digest: sha })
    }
    fn publication_visible<D: RangeDomain>(
        &self,
        publication: &Publication,
        range: &CommittedRange<D>,
    ) -> Result<bool> {
        if publication.range_id != range.manifest().range_id || publication.manifest_digest != range.manifest_digest() {
            return Err(locate_error!(integrity(), "delivery.file_sink.visibility.publication_matches_range"));
        }
        let sha: Option<String> = self
            .journal
            .query_row("SELECT manifest_sha FROM publications WHERE range_id=?1", [&publication.range_id], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        match sha {
            Some(sha) if sha != publication.manifest_digest => {
                Err(locate_error!(integrity(), "delivery.file_sink.visibility.stored_digest_matches"))
            }
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }
}
