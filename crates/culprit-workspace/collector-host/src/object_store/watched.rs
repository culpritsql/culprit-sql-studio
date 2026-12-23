//! The archive's transport, and since when it hasn't answered.
use super::*;
use culprit_collector::delivery::recovery::{ArchiveSilence, unreachable};
use std::sync::{Mutex, PoisonError};
use tokio::time::Instant;

pub(super) struct Watched {
    transport: Arc<dyn ObjectTransport>,
    silence: Mutex<Option<ArchiveSilence>>,
}

/// A caller that gives up drops its request, and that is no answer either.
struct Request<'a> {
    silence: &'a Mutex<Option<ArchiveSilence>>,
    answered: bool,
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        let mut silence = self.silence.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        *silence = (!self.answered)
            .then(|| ArchiveSilence { since: silence.map_or(now, |silence| silence.since), last_asked: now });
    }
}

impl Watched {
    pub fn new(transport: Arc<dyn ObjectTransport>) -> Self {
        Self { transport, silence: Mutex::default() }
    }
    pub fn silence(&self) -> Option<ArchiveSilence> {
        *self.silence.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// A store without the archive's root answers for nobody.
    async fn ask<T>(&self, answer: impl Future<Output = Result<T>>, has_archive: impl Fn(&T) -> bool) -> Result<T> {
        let mut request = Request { silence: &self.silence, answered: false };
        let answer = answer.await;
        request.answered = match &answer {
            Ok(object) => has_archive(object),
            Err(error) => !unreachable(error),
        };
        answer
    }
}

#[async_trait]
impl ObjectReadTransport for Watched {
    fn native_reads_settled(&self) -> bool {
        self.transport.native_reads_settled()
    }
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.ask(self.transport.get(key), |object| key != ROOT_KEY || object.is_some()).await
    }
}

#[async_trait]
impl ObjectTransport for Watched {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.ask(self.transport.put(key, bytes, condition), |_| true).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        self.ask(self.transport.put_file(key, path, bytes), |_| true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::Duration;

    /// Answers with an object that isn't there, with an error, or never.
    struct Archive(AtomicU8);
    const ANSWERS: u8 = 0;
    const REFUSES: u8 = 1;
    const HANGS: u8 = 2;
    const DAMAGED: u8 = 3;

    #[async_trait]
    impl ObjectReadTransport for Archive {
        async fn get(&self, _: &str) -> Result<Option<ObjectRead>> {
            match self.0.load(Ordering::SeqCst) {
                ANSWERS => Ok(None),
                REFUSES => Err(transport_error()),
                HANGS => std::future::pending().await,
                _ => Err(integrity()),
            }
        }
    }
    #[async_trait]
    impl ObjectTransport for Archive {
        async fn put(&self, _: &str, _: Vec<u8>, _: WriteCondition<'_>) -> Result<ObjectWrite> {
            self.get("").await.map(|_| ObjectWrite::Written)
        }
        async fn put_file(&self, _: &str, _: &Path, _: u64) -> Result<ObjectWrite> {
            self.get("").await.map(|_| ObjectWrite::Written)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_archive_is_silent_from_its_first_missing_answer_until_the_next_answer_of_any_kind() {
        let archive = Arc::new(Archive(AtomicU8::new(ANSWERS)));
        let watched = Watched::new(archive.clone());
        let set = |state| archive.0.store(state, Ordering::SeqCst);
        assert!(watched.get("key").await.is_ok() && watched.silence().is_none());

        set(REFUSES);
        let since = Instant::now();
        watched.put_file("key", Path::new("file"), 1).await.err().unwrap();
        set(HANGS);
        tokio::time::timeout(Duration::from_secs(30), watched.get("key")).await.err().unwrap();
        let silence = watched.silence().unwrap();
        assert_eq!((silence.since, silence.last_asked), (since, since + Duration::from_secs(30)));

        set(DAMAGED);
        watched.get("key").await.err().unwrap();
        assert!(watched.silence().is_none(), "a damaged object is an answer");
        set(REFUSES);
        watched.put("key", vec![], WriteCondition::Absent).await.err().unwrap();
        assert!(watched.silence().is_some());
        set(ANSWERS);
        watched.get("key").await.unwrap();
        assert!(watched.silence().is_none());
        watched.get(ROOT_KEY).await.unwrap();
        assert!(watched.silence().is_some(), "without its root there is no archive");
    }
}
