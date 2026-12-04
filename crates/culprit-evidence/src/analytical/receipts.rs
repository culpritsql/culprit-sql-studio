//! Store-independent bounded receipt pagination over exact native physical projections.
use super::{
    ProjectionCatalog,
    indexes::{ExpectedRow, IndexKey, ProjectionIndexes},
    read_store::AnalyticalReadStore,
    read_store::MAX_READ_RESPONSE_BYTES,
};
use crate::delivery::{receipts::ReceiptPage, recovery::CommittedRange};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::MAX_CURSOR_BYTES;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
const PAGE_RESPONSE_BYTES: usize = 12 * 1024 * 1024;
pub struct ReceiptReader {
    store: Arc<dyn AnalyticalReadStore>,
    catalog: Arc<dyn ProjectionCatalog>,
    indexes: Arc<ProjectionIndexes>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    manifest: String,
    batch: usize,
    after: usize,
}
impl ReceiptReader {
    pub fn new(
        store: Arc<dyn AnalyticalReadStore>,
        catalog: Arc<dyn ProjectionCatalog>,
        indexes: Arc<ProjectionIndexes>,
    ) -> Self {
        Self { store, catalog, indexes }
    }
    pub async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage> {
        if page_rows == 0 || page_rows > 10_000 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        if range.manifest().contract.destination() != self.store.destination() {
            return Err(locate_error!(
                DeliveryProblem::DestinationChanged.error(),
                "evidence.analytical_receipts.destination"
            ));
        }
        if range.manifest().contract.schema_digest() != self.catalog.digest() {
            return Err(locate_error!(
                DeliveryProblem::UnsupportedSchema.error(),
                "evidence.analytical_receipts.schema"
            ));
        }
        let mut position = match cursor {
            Some(text) if text.len() <= MAX_CURSOR_BYTES => serde_json::from_str::<Cursor>(text)
                .map_err(|_| locate_error!(invalid(), "evidence.analytical_receipts.cursor_json"))?,
            Some(_) => return Err(locate_error!(invalid(), "evidence.analytical_receipts.cursor_length")),
            None => {
                self.store.audit_membership(range, MAX_READ_RESPONSE_BYTES).await?;
                Cursor { manifest: range.manifest_digest().into(), batch: 0, after: 0 }
            }
        };
        if position.manifest != range.manifest_digest()
            || position.batch >= range.manifest().batches.len() && cursor.is_some()
        {
            return Err(locate_error!(invalid(), "evidence.analytical_receipts.cursor_manifest_and_batch"));
        }
        while let Some(batch) = range.manifest().batches.get(position.batch) {
            if !batch.delivery_required || batch.rows.is_empty() {
                if position.after != 0 {
                    return Err(locate_error!(invalid(), "evidence.analytical_receipts.skipped_batch_offset"));
                }
                position.batch += 1;
                continue;
            }
            if position.after >= batch.rows.len() {
                return Err(locate_error!(invalid(), "evidence.analytical_receipts.batch_offset"));
            }
            let schema = self.catalog.schema(batch.stream)?;
            let key = IndexKey::for_batch(range, &batch.batch_id, schema.digest())?;
            let expected = self.indexes.read(&key).await?;
            let until = page_end(&expected, position.after, page_rows as usize)?;
            let rows = self.store.rows(range, &batch.batch_id, position.after, until, PAGE_RESPONSE_BYTES).await?.rows;
            if rows.len() > until - position.after {
                return Err(locate_error!(invalid(), "evidence.analytical_receipts.page_size"));
            }
            let ordinal_column = schema
                .columns()
                .iter()
                .position(|column| column.name == "RowOrdinal")
                .ok_or_else(|| locate_error!(invalid(), "evidence.analytical_receipts.ordinal_column"))?;
            let mut receipts = Vec::with_capacity(rows.len());
            for row in rows {
                let ordinal = row
                    .get(ordinal_column)
                    .and_then(Value::as_u64)
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|ordinal| *ordinal > position.after && *ordinal <= until)
                    .ok_or_else(|| locate_error!(invalid(), "evidence.analytical_receipts.ordinal_bounds"))?;
                if schema.returned_digest(&row)? != expected[ordinal - 1].digest {
                    return Err(locate_error!(invalid(), "evidence.analytical_receipts.projected_digest"));
                }
                receipts.push(batch.rows[ordinal - 1].clone());
            }
            if until == batch.rows.len() {
                position.batch += 1;
                position.after = 0;
            } else {
                position.after = until;
            }
            // Skip only explicitly empty or recovery-only streams; empty successful ranges still passed the audit.
            while range
                .manifest()
                .batches
                .get(position.batch)
                .is_some_and(|batch| !batch.delivery_required || batch.rows.is_empty())
            {
                position.batch += 1;
            }
            let next_cursor = if position.batch < range.manifest().batches.len() {
                Some(
                    serde_json::to_string(&position)
                        .map_err(|_| locate_error!(invalid(), "evidence.analytical_receipts.cursor_serialize"))?,
                )
            } else {
                None
            };
            return Ok(ReceiptPage { rows: receipts, next_cursor, complete: true });
        }
        Ok(ReceiptPage { rows: vec![], next_cursor: None, complete: true })
    }
}
fn page_end(expected: &[ExpectedRow], after: usize, limit: usize) -> Result<usize> {
    let mut end = after;
    let mut bytes = 0usize;
    for row in expected.iter().skip(after).take(limit) {
        if row.response_bytes as usize > PAGE_RESPONSE_BYTES.saturating_sub(bytes) {
            break;
        }
        bytes += row.response_bytes as usize;
        end += 1;
    }
    if end == after {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(end)
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_and_row_budgets_both_bound_pages_and_all_rows_remain_reachable() {
        let row = ExpectedRow::new([7; 32], 500_000).unwrap();
        let rows = vec![row; 1000];
        let first = page_end(&rows, 0, 1000).unwrap();
        assert!((1..1000).contains(&first));
        assert!(rows[..first].iter().map(|row| row.response_bytes as usize).sum::<usize>() <= PAGE_RESPONSE_BYTES);
        assert_eq!(page_end(&rows, 0, 3).unwrap(), 3);
        let mut after = 0;
        while after < rows.len() {
            after = page_end(&rows, after, 1000).unwrap();
        }
        assert_eq!(after, 1000);
        assert!(page_end(&[], 0, 1000).is_err());
    }
}
