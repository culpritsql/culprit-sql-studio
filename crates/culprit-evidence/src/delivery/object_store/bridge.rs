//! Bounded ownership bridge for blocking object transports. Native EOF is required before successful async EOF.
use super::transport::ObjectRead;
use culprit_model::Result;
use culprit_model::error::{FailureClass, IoFailure, StorageCode};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::{
    io,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
};

pub const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
pub type Chunk = io::Result<Vec<u8>>;
pub struct Download {
    pub etag: String,
    pub bytes: u64,
    pub body: Box<dyn io::Read + Send>,
}
pub async fn download(
    permit: OwnedSemaphorePermit,
    read: impl FnOnce() -> Result<Option<Download>> + Send + 'static,
) -> Result<Option<ObjectRead>> {
    let (metadata, reply) = oneshot::channel();
    let (chunks, receiver) = mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match read() {
            Ok(Some(download)) => {
                if metadata.send(Ok(Some((download.etag, download.bytes)))).is_ok() {
                    stream(download.body, download.bytes, chunks);
                }
            }
            Ok(None) => {
                let _ = metadata.send(Ok(None));
            }
            Err(error) => {
                let _ = metadata.send(Err(error));
            }
        }
    });
    let Some((etag, bytes)) = reply.await.map_err(|_| locate_error!(transport()))?? else { return Ok(None) };
    Ok(Some(ObjectRead { etag, bytes, body: Box::pin(DownloadReader::new(receiver)) }))
}
pub struct DownloadReader {
    receiver: mpsc::Receiver<Chunk>,
    chunk: Vec<u8>,
    offset: usize,
    finished: bool,
}
impl DownloadReader {
    pub fn new(receiver: mpsc::Receiver<Chunk>) -> Self {
        Self { receiver, chunk: vec![], offset: 0, finished: false }
    }
}
impl AsyncRead for DownloadReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.finished {
            return Poll::Ready(Ok(()));
        }
        if self.offset == self.chunk.len() {
            match self.receiver.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => {
                    self.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    self.chunk = chunk;
                    self.offset = 0;
                }
                Poll::Ready(Some(Err(error))) => {
                    self.finished = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(None) => {
                    self.finished = true;
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
        }
        let count = output.remaining().min(self.chunk.len() - self.offset);
        output.put_slice(&self.chunk[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}
pub fn stream(mut body: impl io::Read, bytes: u64, sender: mpsc::Sender<Chunk>) {
    let mut total = 0u64;
    loop {
        let mut chunk = vec![0; DOWNLOAD_CHUNK_BYTES];
        let count = match body.read(&mut chunk) {
            Ok(count) => count,
            Err(_) => {
                let _ = sender.blocking_send(Err(io::ErrorKind::ConnectionReset.into()));
                return;
            }
        };
        total += count as u64;
        if total > bytes || (count == 0 && total != bytes) {
            let _ = sender.blocking_send(Err(io::ErrorKind::UnexpectedEof.into()));
            return;
        }
        chunk.truncate(count);
        if sender.blocking_send(Ok(chunk)).is_err() || count == 0 {
            return;
        }
    }
}
fn transport() -> culprit_model::Error {
    DeliveryProblem::Transport.error()
}

fn upload_io(error: culprit_model::Error, cause: &io::Error, path: &Path) -> culprit_model::Error {
    let Some(code) = cause.raw_os_error() else { return error };
    error
        .with_class(FailureClass::Io { kind: IoFailure::from(cause.kind()), code: Some(StorageCode::Os(code)) })
        .attach_storage_detail(cause.to_string(), Some(path))
}

/// The caller retains the file lease until the open completes. The handle then pins the payload for transport.
pub async fn open_upload(path: &Path, bytes: u64) -> Result<std::fs::File> {
    let source = path.to_owned();
    tokio::task::spawn_blocking(move || open_file(&source, bytes)).await.map_err(|_| locate_error!(transport()))?
}

fn open_file(path: &Path, bytes: u64) -> Result<std::fs::File> {
    if !std::fs::symlink_metadata(path).map_err(|io| upload_io(locate_error!(transport()), &io, path))?.is_file() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.recovery_upload.path_type"));
    }
    let file = std::fs::File::open(path).map_err(|io| upload_io(locate_error!(transport()), &io, path))?;
    let metadata = file.metadata().map_err(|io| upload_io(locate_error!(transport()), &io, path))?;
    if !metadata.is_file() || metadata.len() != bytes {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.recovery_upload.opened_file_shape"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::ErrorDetail;
    use std::sync::Arc;
    use tokio::{io::AsyncReadExt, sync::Semaphore};

    #[tokio::test]
    async fn a_short_object_download_is_a_transport_failure_without_a_filesystem_class() {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let object = download(permit, || {
            Ok(Some(Download { etag: "one".into(), bytes: 2, body: Box::new(io::Cursor::new([0])) }))
        })
        .await
        .unwrap()
        .unwrap();
        let error = super::super::read_bytes(object, 2).await.unwrap_err();

        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));
        let diagnostic = error.diagnostic().unwrap();
        assert!(diagnostic.locator_in_test().is_some());
        assert_eq!(diagnostic.class, None);
    }

    #[tokio::test]
    async fn an_invalid_upload_path_has_only_the_transport_error_and_locator() {
        let path = Path::new("private-upload-path-canary\0");
        let cause = std::fs::symlink_metadata(path).unwrap_err();
        assert_eq!(cause.raw_os_error(), None);
        let error = open_upload(path, 0).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));
        let diagnostic = error.diagnostic().unwrap();
        assert!(diagnostic.locator_in_test().is_some());
        assert_eq!(diagnostic.class, None);
        assert!(culprit_model::error::local_operation_error_detail(&error).is_none());
    }

    #[tokio::test]
    async fn upload_distinguishes_a_missing_file_from_an_invalid_file_shape() {
        let executable = std::env::current_exe().unwrap();
        let directory = executable.parent().unwrap();
        let missing = directory.join(culprit_admission::durable_fs::random_id().unwrap());
        let error = open_upload(&missing, 0).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));
        let diagnostic = error.diagnostic().unwrap();
        assert!(diagnostic.locator_in_test().is_some());
        let cause = std::fs::symlink_metadata(&missing).unwrap_err();
        assert_eq!(
            diagnostic.class,
            Some(FailureClass::Io { kind: IoFailure::NotFound, code: cause.raw_os_error().map(StorageCode::Os) })
        );
        let local = culprit_model::error::local_operation_error_detail(&error).unwrap();
        assert!(local.contains(&cause.to_string()));
        assert!(local.contains(&missing.display().to_string()));
        assert!(!serde_json::to_string(&error).unwrap().contains(&missing.display().to_string()));

        let error = open_upload(directory, 0).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        let diagnostic = error.diagnostic().unwrap();
        assert_eq!(diagnostic.locator_in_test(), Some("evidence.recovery_upload.path_type"));
        assert_eq!(diagnostic.class, None);
    }

    #[tokio::test]
    async fn lost_native_worker_is_an_error_instead_of_successful_eof() {
        let (sender, receiver) = mpsc::channel(1);
        sender.send(Ok(b"prefix".to_vec())).await.unwrap();
        drop(sender);
        let mut reader = DownloadReader::new(receiver);
        let error = reader.read_to_end(&mut vec![]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
    struct Blocked(std::sync::mpsc::Receiver<()>);
    impl io::Read for Blocked {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.recv_timeout(std::time::Duration::from_secs(5)).map_err(io::Error::other)?;
            Ok(0)
        }
    }
    #[tokio::test]
    async fn dropping_a_download_keeps_native_admission_owned_until_the_worker_finishes() {
        let gate = Arc::new(Semaphore::new(1));
        let (release, blocked) = std::sync::mpsc::channel();
        let object = download(gate.clone().try_acquire_owned().unwrap(), move || {
            Ok(Some(Download { etag: "one".into(), bytes: 0, body: Box::new(Blocked(blocked)) }))
        })
        .await
        .unwrap()
        .unwrap();
        drop(object);
        assert!(gate.try_acquire().is_err(), "an abandoned native read still owns its permit");
        release.send(()).unwrap();
        let permit = tokio::time::timeout(std::time::Duration::from_secs(5), gate.acquire()).await.unwrap().unwrap();
        drop(permit);
    }
}
