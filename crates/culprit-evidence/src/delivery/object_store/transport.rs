//! Conditional object operations. Native transports own HTTP and receive credentials from the host.
use crate::delivery::contract::MAX_RANGE_BYTES;
use crate::delivery::recovery::RecoveryReader;
use async_trait::async_trait;
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::fs::File;
use std::io::{Read, Seek, Take};

pub struct ObjectRead {
    pub etag: String,
    pub bytes: u64,
    pub body: RecoveryReader,
}

pub enum WriteCondition<'a> {
    Absent,
    Matches(&'a str),
}

pub enum ObjectWrite {
    /// With the object's new ETag, if the service named one.
    Written(Option<String>),
    ConditionNotMet,
}

/// One transport is bound to one account/container/prefix. Keys are relative to that namespace.
/// Implementations disable redirects and automatic write retries, bound response bodies, and stream files.
/// A write whose acknowledgement is lost returns an error; callers reconcile durable state before retrying.
#[async_trait]
pub trait ObjectReadTransport: Send + Sync {
    /// True only once all native work has finished, including downloads whose caller was cancelled.
    fn native_reads_settled(&self) -> bool {
        false
    }
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>>;
}

#[async_trait]
pub trait ObjectTransport: ObjectReadTransport {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite>;
    /// The caller owns validation. The transport receives the same file the caller checked.
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite>;
}

/// A pinned payload and the digest computed by its producer. No transport needs its pathname.
pub struct FileUpload {
    file: File,
    bytes: u64,
    sha256: String,
}

impl FileUpload {
    pub fn new(file: File, bytes: u64, sha256: &str) -> Result<Self> {
        if bytes > MAX_RANGE_BYTES {
            return Err(DeliveryProblem::Capacity.error());
        }
        if !culprit_model::valid_digest(sha256) {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(Self { file, bytes, sha256: sha256.to_owned() })
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Check the handle again at send time, on the transport's blocking worker.
    pub fn into_reader(mut self) -> Result<Take<File>> {
        let metadata = self.file.metadata().map_err(|_| DeliveryProblem::Transport.error())?;
        if !metadata.is_file() || metadata.len() != self.bytes {
            return Err(DeliveryProblem::Integrity.error());
        }
        self.file.rewind().map_err(|_| DeliveryProblem::Storage.error())?;
        Ok(self.file.take(self.bytes))
    }
}

/// Generated recovery keys are relative and canonical; no query, traversal, escaping or empty path component.
pub fn valid_object_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1024
        && key.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::digest;

    #[test]
    fn a_file_upload_checks_its_limits_and_rewinds_the_pinned_handle_at_send_time() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let body = std::fs::read(&path).unwrap();
        let bytes = body.len() as u64;
        let sha = digest(&body);
        let upload = |size, hash: &str| {
            let mut handle = File::open(&path).unwrap();
            handle.seek(std::io::SeekFrom::End(0)).unwrap();
            FileUpload::new(handle, size, hash)
        };
        let refused = |problem: DeliveryProblem| problem.error().detail;
        assert_eq!(upload(bytes, "bad-digest").err().unwrap().detail, refused(DeliveryProblem::Integrity));
        assert_eq!(upload(MAX_RANGE_BYTES + 1, &sha).err().unwrap().detail, refused(DeliveryProblem::Capacity));
        let short = upload(bytes + 1, &sha).unwrap();
        assert_eq!(short.into_reader().err().unwrap().detail, refused(DeliveryProblem::Integrity));
        let pinned = upload(bytes, &sha).unwrap();
        assert_eq!(pinned.sha256(), sha);
        let mut received = Vec::new();
        pinned.into_reader().unwrap().read_to_end(&mut received).unwrap();
        assert_eq!(received, body);
    }
}
