use super::*;
use crate::delivery::object_store::{ObjectReadTransport, PayloadObject, RecoveryReader, read_bytes, read_json};
use culprit_model::plan::digest;
use std::{collections::VecDeque, io::Cursor, sync::Arc};

/// Stream one reconstructed line at a time. Dropping the reader drops its pending read and its cache.
pub(in crate::delivery::object_store) async fn open(
    transport: Arc<dyn ObjectReadTransport>,
    scope: &str,
    batch: &PayloadObject,
) -> Result<RecoveryReader> {
    let (index, _) = read_json::<PlanBatch>(&*transport, &batch.object, MAX_DIRECTORY_BYTES)
        .await?
        .ok_or_else(|| locate_error!(integrity(), "evidence.plan_batch.missing"))?;
    if index.pages.is_empty() || index.pages.len() > MAX_PAGES || index.pages.iter().any(|key| !valid_digest(key)) {
        return Err(locate_error!(integrity(), "evidence.plan_batch.pages"));
    }
    let reader = Reader {
        transport,
        scope: scope.to_owned(),
        pages: index.pages.into_iter(),
        rows: Vec::new().into_iter(),
        packs: VecDeque::new(),
        remaining: batch.bytes,
        rows_left: MAX_RANGE_RECORDS,
    };
    let stream = futures_util::stream::try_unfold(reader, |mut reader| async move {
        let line = reader.next().await.map_err(std::io::Error::other)?;
        Ok::<_, std::io::Error>(line.map(|bytes| (Cursor::new(bytes), reader)))
    });
    Ok(Box::pin(tokio_util::io::StreamReader::new(stream)))
}

struct Reader {
    transport: Arc<dyn ObjectReadTransport>,
    scope: String,
    pages: std::vec::IntoIter<String>,
    rows: std::vec::IntoIter<PlanLine>,
    packs: VecDeque<(String, Vec<u8>)>,
    remaining: u64,
    rows_left: usize,
}

impl Reader {
    async fn load(&self, key: String, expected: &str, limit: usize) -> Result<Vec<u8>> {
        let object =
            self.transport.get(&key).await?.ok_or_else(|| locate_error!(integrity(), "evidence.plan_part.missing"))?;
        let bytes = read_bytes(object, limit).await?;
        if digest(&bytes) != expected {
            return Err(locate_error!(integrity(), "evidence.plan_part.digest"));
        }
        Ok(bytes)
    }

    async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.rows.len() == 0 {
            let Some(page) = self.pages.next() else {
                if self.remaining != 0 {
                    return Err(locate_error!(integrity(), "evidence.plan_batch.early_end"));
                }
                return Ok(None);
            };
            let bytes = self.load(page_key(&self.scope, &page), &page, MAX_PAGE_BYTES).await?;
            let rows: Vec<PlanLine> = serde_json::from_slice(&bytes)
                .map_err(|_| locate_error!(integrity(), "evidence.plan_page.encoding"))?;
            if rows.is_empty() || rows.len() > MAX_PAGE_ROWS || rows.len() > self.rows_left {
                return Err(locate_error!(integrity(), "evidence.plan_page.row_count"));
            }
            self.rows_left -= rows.len();
            self.rows = rows.into_iter();
        }
        let row = self.rows.next().ok_or_else(|| locate_error!(integrity()))?;
        let mut line = row.prefix.into_bytes();
        if let Some(location) = row.body {
            line.extend_from_slice(self.body(&location).await?);
        }
        line.extend_from_slice(row.suffix.as_bytes());
        if line.len() > MAX_RECORD_BYTES || line.last() != Some(&b'\n') || line.len() as u64 > self.remaining {
            return Err(locate_error!(integrity(), "evidence.plan_page.line_size"));
        }
        self.remaining -= line.len() as u64;
        Ok(Some(line))
    }

    async fn body(&mut self, location: &BodyLocation) -> Result<&[u8]> {
        if !location.valid() {
            return Err(locate_error!(integrity(), "evidence.plan_body.location"));
        }
        if let Some(index) = self.packs.iter().position(|(hash, _)| hash == &location.pack) {
            let pack = self.packs.remove(index).ok_or_else(|| locate_error!(integrity()))?;
            self.packs.push_front(pack);
        } else {
            let bytes = self.load(pack_key(&self.scope, &location.pack), &location.pack, MAX_PACK_BYTES).await?;
            let pack = expand(&bytes)?;
            const MAX_CACHED_PACKS: usize = 16;
            let mut used = self.packs.iter().map(|(_, p)| p.len()).sum::<usize>();
            while self.packs.len() >= MAX_CACHED_PACKS || used + pack.len() > MAX_RECORD_BYTES {
                let (_, old) = self.packs.pop_back().ok_or_else(|| locate_error!(integrity()))?;
                used -= old.len();
            }
            self.packs.push_front((location.pack.clone(), pack));
        }
        location.text(&self.packs.front().ok_or_else(|| locate_error!(integrity()))?.1)
    }
}
