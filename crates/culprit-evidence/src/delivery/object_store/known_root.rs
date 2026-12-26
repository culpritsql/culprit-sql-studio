//! The root as an answer knows it. It names every capture that waits for the warehouse or for its diagnosis, so it can be
//! the largest object of an archive, while a range needs only the newest commit of it.
use super::{CommitIndex, ObjectReadTransport, StoredRoot, committed, integrity, read_root};
use crate::delivery::contract::Contract;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::ArchiveRootRead;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

struct SeenRoot {
    store_id: String,
    head: Option<CommitIndex>,
    read: ArchiveRootRead,
}

/// Reads the root for the first range of an answer and keeps it for the others. Commits are only ever added, so what it
/// confirms stays confirmed. It is read again only if a range turns out to be newer.
#[derive(Default)]
pub struct KnownRoot(Mutex<Option<Arc<SeenRoot>>>);

impl KnownRoot {
    /// When it was read last, and how large it was.
    pub fn last_read(&self) -> Option<ArchiveRootRead> {
        self.seen().as_ref().map(|seen| seen.read.clone())
    }

    fn seen(&self) -> MutexGuard<'_, Option<Arc<SeenRoot>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) async fn store_id(&self, transport: &dyn ObjectReadTransport, contract: &Contract) -> Result<String> {
        Ok(self.reaching(None, transport, contract).await?.store_id.clone())
    }

    /// The commit of a range, given the index that is saved for it.
    pub(super) async fn committed(
        &self,
        range_id: &str,
        saved: Option<CommitIndex>,
        transport: &dyn ObjectReadTransport,
        contract: &Contract,
    ) -> Result<Option<CommitIndex>> {
        let seen = self.reaching(saved.as_ref(), transport, contract).await?;
        committed(seen.head.as_ref(), range_id, saved)
    }

    /// The root that this answer has. If `index` is newer, it's the root of now.
    async fn reaching(
        &self,
        index: Option<&CommitIndex>,
        transport: &dyn ObjectReadTransport,
        contract: &Contract,
    ) -> Result<Arc<SeenRoot>> {
        let known = self.seen().clone();
        let order = index.map_or(0, |index| index.order);
        if let Some(seen) = known.as_ref().filter(|seen| order <= seen.head.as_ref().map_or(0, |head| head.order)) {
            return Ok(seen.clone());
        }
        let at = chrono::Utc::now();
        let StoredRoot { root, bytes, .. } =
            read_root(transport).await?.ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        root.validate(contract)?;
        if known.is_some_and(|seen| seen.store_id != root.store_id) {
            return Err(locate_error!(integrity(), "evidence.known_root.store_identity"));
        }
        let read = ArchiveRootRead { at: at.to_rfc3339(), bytes };
        let seen = Arc::new(SeenRoot { store_id: root.store_id, head: root.head, read });
        *self.seen() = Some(seen.clone());
        Ok(seen)
    }
}
