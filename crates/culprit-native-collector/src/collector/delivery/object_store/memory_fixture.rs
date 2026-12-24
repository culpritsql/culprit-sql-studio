//! In-memory transport with the same conditional writes and read counts as the recovery tests.
use async_trait::async_trait;
use culprit_evidence::delivery::object_store::{state::ROOT_KEY, transport::*};
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::io::AsyncReadExt;

fn transport_error() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}

#[derive(Clone)]
pub(super) struct Object {
    etag: String,
    pub(super) bytes: Vec<u8>,
}
struct Fault {
    key: String,
    kind: FaultKind,
}
#[derive(Clone, Copy, PartialEq)]
enum FaultKind {
    NotWritten,
    AnswerLost,
    /// The answer got lost on the way, and whoever repeated the write there was told that the object has changed.
    Repeated,
}
#[derive(Default)]
pub(super) struct Memory {
    pub(super) objects: BTreeMap<String, Object>,
    sequence: u64,
    fault: Option<Fault>,
    silent: bool,
    pub(super) reads: BTreeMap<String, usize>,
}
#[derive(Default)]
pub struct MemoryBlobs(pub(super) Mutex<Memory>, pub(super) Mutex<Option<Arc<Pause>>>);
#[derive(Default)]
pub(super) struct Pause {
    pub(super) entered: tokio::sync::Notify,
    pub(super) release: tokio::sync::Notify,
}
impl MemoryBlobs {
    pub fn root_reads(&self) -> usize {
        self.0.lock().unwrap().reads.get(ROOT_KEY).copied().unwrap_or(0)
    }
    pub fn corrupt_original_pointer(&self, hash: &str) {
        self.0.lock().unwrap().objects.get_mut(&format!("diagnostic-originals/{hash}.json")).unwrap().bytes =
            b"{}".to_vec();
    }
    pub fn fail(&self, key: &str, after_write: bool) {
        let kind = if after_write { FaultKind::AnswerLost } else { FaultKind::NotWritten };
        self.0.lock().unwrap().fault = Some(Fault { key: key.into(), kind });
    }
    /// Whether it answers no read at all.
    pub fn set_silent(&self, silent: bool) {
        self.0.lock().unwrap().silent = silent;
    }
    pub fn lose_payloads(&self) {
        self.0.lock().unwrap().objects.retain(|key, _| !key.starts_with("payloads/"));
    }
    /// The size stays, so only the digest tells.
    pub fn damage_payloads(&self) {
        let mut state = self.0.lock().unwrap();
        for (_, object) in state.objects.iter_mut().filter(|(key, _)| key.starts_with("payloads/")) {
            object.bytes.reverse();
        }
    }
    pub fn payload_reads(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .reads
            .iter()
            .filter(|(key, _)| key.starts_with("payloads/"))
            .map(|(_, count)| count)
            .sum()
    }
    pub fn repeat_write(&self, key: &str) {
        self.0.lock().unwrap().fault = Some(Fault { key: key.into(), kind: FaultKind::Repeated });
    }
    fn write(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        let mut state = self.0.lock().unwrap();
        let allowed = match condition {
            WriteCondition::Absent => !state.objects.contains_key(key),
            WriteCondition::Matches(etag) => state.objects.get(key).is_some_and(|object| object.etag == etag),
        };
        if !allowed {
            return Ok(ObjectWrite::ConditionNotMet);
        }
        let fault = if state.fault.as_ref().is_some_and(|fault| fault.key == key) { state.fault.take() } else { None };
        let fault = fault.map(|fault| fault.kind);
        if fault == Some(FaultKind::NotWritten) {
            return Err(transport_error());
        }
        state.sequence += 1;
        let etag = format!("\"{}\"", state.sequence);
        state.objects.insert(key.into(), Object { etag: etag.clone(), bytes });
        match fault {
            Some(FaultKind::Repeated) => Ok(ObjectWrite::ConditionNotMet),
            Some(_) => Err(transport_error()),
            None => Ok(ObjectWrite::Written(Some(etag))),
        }
    }
}
#[async_trait]
impl ObjectTransport for MemoryBlobs {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        let pause = if key == ROOT_KEY { self.1.lock().unwrap().take() } else { None };
        if let Some(pause) = pause {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
        self.write(key, bytes, condition)
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        let file = tokio::fs::File::open(path).await.map_err(|_| transport_error())?;
        let mut contents = Vec::new();
        file.take(bytes + 1).read_to_end(&mut contents).await.map_err(|_| transport_error())?;
        if contents.len() as u64 != bytes {
            return Err(DeliveryProblem::Integrity.error());
        }
        self.write(key, contents, WriteCondition::Absent)
    }
}
#[async_trait]
impl ObjectReadTransport for MemoryBlobs {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        let mut state = self.0.lock().unwrap();
        *state.reads.entry(key.into()).or_default() += 1;
        if state.silent {
            return Err(transport_error());
        }
        Ok(state.objects.get(key).cloned().map(|object| ObjectRead {
            etag: object.etag,
            bytes: object.bytes.len() as u64,
            body: Box::pin(std::io::Cursor::new(object.bytes)),
        }))
    }
}
