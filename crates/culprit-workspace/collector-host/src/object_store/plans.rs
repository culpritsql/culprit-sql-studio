//! Stage a bounded page of plan records at a time. Write new plan bodies first, then the row envelopes,
//! then the batch index. The ordinary commit reads the original NDJSON back and verifies it before publication.
mod directory;
mod line;
use super::*;
use culprit_evidence::delivery::object_store::plans::*;
pub(super) use directory::ScopeWriters;
use line::SealedLine;
use std::collections::BTreeMap;
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Default)]
struct Page {
    bodies: BTreeMap<String, Vec<u8>>,
    lines: Vec<SealedLine>,
    bytes: usize,
}

impl Page {
    fn full_with(&self, bytes: usize) -> bool {
        !self.lines.is_empty() && (self.lines.len() == MAX_PAGE_ROWS || self.bytes + bytes > TARGET_PAGE_BYTES)
    }

    fn add(&mut self, line: Vec<u8>) -> Result<()> {
        self.bytes += line.len();
        let line = String::from_utf8(line).map_err(|_| locate_error!(integrity(), "delivery.plan_batch.utf8"))?;
        self.lines.push(SealedLine::split(line, &mut self.bodies)?);
        Ok(())
    }

    async fn publish<P: RecoveryPolicy>(
        self,
        store: &ObjectRecoveryStore<P>,
        scope: &str,
    ) -> Result<culprit_model::OriginalDigest> {
        let locations = directory::store(store, scope, self.bodies).await?;
        let rows = self.lines.into_iter().map(|line| line.locate(&locations)).collect::<Result<Vec<_>>>()?;
        let bytes = encode(&rows, MAX_PAGE_BYTES)?;
        let hash = digest(&bytes);
        store.immutable(&page_key(scope, &hash), bytes).await?;
        Ok(hash.into())
    }
}

pub(super) async fn stage<P: RecoveryPolicy>(
    store: &ObjectRecoveryStore<P>,
    batch: &PayloadObject,
    scope: &str,
    file: tokio::fs::File,
) -> Result<()> {
    let mut reader = BufReader::new(file);
    let mut index = PlanBatch { pages: Vec::new() };
    let mut page = Page::default();
    let mut remaining = batch.bytes;
    while remaining > 0 {
        let mut line = Vec::new();
        let bytes = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        if bytes > MAX_RECORD_BYTES || bytes as u64 > remaining || line.last() != Some(&b'\n') {
            return Err(locate_error!(integrity(), "delivery.plan_batch.record_size"));
        }
        if page.full_with(bytes) {
            index.pages.push(page.publish(store, scope).await?);
            page = Page::default();
        }
        page.add(line)?;
        remaining -= bytes as u64;
    }
    index.pages.push(page.publish(store, scope).await?);
    store.immutable(&batch.object, encode(&index, MAX_DIRECTORY_BYTES)?).await
}
