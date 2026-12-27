//! A directory that keeps the object transport's contract. Tests run the shipping protocol over it, also across the
//! death of the process. It promises nothing after a power loss.
use super::*;
use culprit_evidence::delivery::object_store::bridge::open_upload;
use std::{collections::BTreeMap, fs, io, io::Read, path::PathBuf, sync::Mutex};

/// A test may open one directory twice. Comparing the ETag and replacing the file must be one step for both.
static WRITES: Mutex<()> = Mutex::new(());

pub struct FileObjects {
    root: PathBuf,
    reads: Mutex<BTreeMap<String, usize>>,
}
impl FileObjects {
    pub fn at(root: &Path) -> Arc<Self> {
        Arc::new(Self { root: root.into(), reads: Mutex::default() })
    }
    /// How often the store asked for this object.
    pub fn reads(&self, key: &str) -> usize {
        self.reads.lock().unwrap().get(key).copied().unwrap_or(0)
    }
    /// Every key the store asked for since the last call, in order of name.
    #[cfg(test)]
    pub fn take_reads(&self) -> Vec<(String, usize)> {
        std::mem::take(&mut *self.reads.lock().unwrap()).into_iter().collect()
    }
    fn path(&self, key: &str) -> Result<PathBuf> {
        valid_object_key(key).then(|| self.root.join(key)).ok_or_else(|| locate_error!(integrity()))
    }
    fn write(&self, key: &str, bytes: &[u8], condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        let path = self.path(key)?;
        let _one_writer = WRITES.lock().unwrap();
        let allowed = match (condition, saved(&path)?) {
            (WriteCondition::Absent, None) => true,
            (WriteCondition::Matches(etag), Some(current)) => digest(&current) == etag,
            _ => false,
        };
        if !allowed {
            return Ok(ObjectWrite::ConditionNotMet);
        }
        let part = path.with_extension("part");
        path.parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(&part, bytes))
            .and_then(|()| fs::rename(&part, &path))
            .map_err(|_| locate_error!(transport_error()))?;
        Ok(ObjectWrite::Written(Some(digest(bytes))))
    }
}
fn saved(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(locate_error!(transport_error())),
    }
}
#[async_trait]
impl ObjectReadTransport for FileObjects {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        *self.reads.lock().unwrap().entry(key.into()).or_default() += 1;
        Ok(saved(&self.path(key)?)?.map(|bytes| ObjectRead {
            etag: digest(&bytes),
            bytes: bytes.len() as u64,
            body: Box::pin(io::Cursor::new(bytes)),
        }))
    }
}
#[async_trait]
impl ObjectTransport for FileObjects {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.write(key, &bytes, condition)
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        let mut contents = Vec::new();
        open_upload(path, bytes)?.read_to_end(&mut contents).map_err(|_| locate_error!(transport_error()))?;
        self.write(key, &contents, WriteCondition::Absent)
    }
    async fn put_verified_file(
        &self,
        key: &str,
        mut file: std::fs::File,
        _path: &Path,
        bytes: u64,
        sha256: &str,
    ) -> Result<ObjectWrite> {
        use std::io::Seek;
        if !culprit_model::valid_digest(sha256) {
            return Err(locate_error!(integrity()));
        }
        let metadata = file.metadata().map_err(|_| locate_error!(transport_error()))?;
        if !metadata.is_file() || metadata.len() != bytes {
            return Err(locate_error!(integrity()));
        }
        file.rewind().map_err(|_| locate_error!(transport_error()))?;
        let mut contents = Vec::new();
        (&mut file).take(bytes + 1).read_to_end(&mut contents).map_err(|_| locate_error!(transport_error()))?;
        if contents.len() as u64 != bytes {
            return Err(locate_error!(integrity()));
        }
        self.write(key, &contents, WriteCondition::Absent)
    }
}
