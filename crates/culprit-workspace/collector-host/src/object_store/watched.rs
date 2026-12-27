//! The archive's transport, and since when it hasn't answered.
use super::*;
use culprit_collector::delivery::recovery::{ArchiveSilence, unreachable};
use culprit_evidence::delivery::sign_in::SignIn;
use std::sync::{Mutex, PoisonError};
use tokio::time::{Duration, Instant};

/// Shorter than the time that a diagnosis gives all its reads together.
const LONG_WAIT: Duration = Duration::from_secs(10);

pub(super) struct Watched {
    transport: Arc<dyn ObjectTransport>,
    heard: Mutex<Heard>,
}

#[derive(Default)]
struct Heard {
    last_answer: Option<Instant>,
    silence: Option<ArchiveSilence>,
}

enum Answer {
    /// The caller dropped the request before its end.
    Dropped,
    Archive,
    /// With the reason when nobody could sign in to it.
    NoArchive(Option<String>),
    /// The object isn't there, and the same would be said without an archive.
    NoObject,
}

struct Request<'a> {
    heard: &'a Mutex<Heard>,
    asked: Instant,
    answer: Answer,
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        // When one of several requests fails, the others are dropped at once. That says nothing about the archive, and
        // neither does a slow request while the archive answers another one.
        let waited_since = heard.last_answer.map_or(self.asked, |answer| answer.max(self.asked));
        let gave_up = || now.duration_since(waited_since) >= LONG_WAIT;
        let known = heard.silence.as_ref();
        let since = known.map_or(now, |silence| silence.since);
        let sign_in = match &self.answer {
            Answer::Archive => {
                *heard = Heard { last_answer: Some(now), silence: None };
                return;
            }
            Answer::NoArchive(sign_in) => sign_in.clone(),
            Answer::Dropped if gave_up() => known.and_then(|silence| silence.sign_in.clone()),
            Answer::Dropped | Answer::NoObject => return,
        };
        heard.silence = Some(ArchiveSilence { since, last_asked: now, sign_in });
    }
}

impl Watched {
    pub fn new(transport: Arc<dyn ObjectTransport>) -> Self {
        Self { transport, heard: Mutex::default() }
    }
    pub fn silence(&self) -> Option<ArchiveSilence> {
        self.heard.lock().unwrap_or_else(PoisonError::into_inner).silence.clone()
    }
    async fn ask<T>(&self, answer: impl Future<Output = Result<T>>, meaning: impl Fn(&T) -> Answer) -> Result<T> {
        let mut request = Request { heard: &self.heard, asked: Instant::now(), answer: Answer::Dropped };
        let answer = answer.await;
        request.answer = match &answer {
            Ok(object) => meaning(object),
            Err(error) if unreachable(error) => Answer::NoArchive(SignIn::of(error).map(|_| error.message.clone())),
            Err(_) => Answer::Archive,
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
        let meaning = |object: &Option<ObjectRead>| match object {
            Some(_) => Answer::Archive,
            None if key == ROOT_KEY => Answer::NoArchive(None),
            None => Answer::NoObject,
        };
        self.ask(self.transport.get(key), meaning).await
    }
}

#[async_trait]
impl ObjectTransport for Watched {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.ask(self.transport.put(key, bytes, condition), |_| Answer::Archive).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        self.ask(self.transport.put_file(key, path, bytes), |_| Answer::Archive).await
    }
    async fn put_verified_file(
        &self,
        key: &str,
        file: std::fs::File,
        path: &Path,
        bytes: u64,
        sha256: &str,
    ) -> Result<ObjectWrite> {
        self.ask(self.transport.put_verified_file(key, file, path, bytes, sha256), |_| Answer::Archive).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{Error, ErrorCode};
    use std::sync::atomic::{AtomicU8, Ordering};

    /// Answers with an object or without one, with an error, or never.
    struct Archive(AtomicU8);
    const ANSWERS: u8 = 0;
    const MISSES: u8 = 4;
    const REFUSES: u8 = 1;
    const HANGS: u8 = 2;
    const DAMAGED: u8 = 3;
    const SIGNED_OUT: u8 = 5;

    #[async_trait]
    impl ObjectReadTransport for Archive {
        async fn get(&self, _: &str) -> Result<Option<ObjectRead>> {
            match self.0.load(Ordering::SeqCst) {
                ANSWERS => Ok(Some(ObjectRead { etag: "one".into(), bytes: 0, body: Box::pin(tokio::io::empty()) })),
                MISSES => Ok(None),
                REFUSES => Err(transport_error()),
                HANGS => std::future::pending().await,
                SIGNED_OUT => Err(SignIn::Archive.failed(Error::new(ErrorCode::AuthFailed, "no token"))),
                _ => Err(integrity()),
            }
        }
    }
    #[async_trait]
    impl ObjectTransport for Archive {
        async fn put(&self, _: &str, _: Vec<u8>, _: WriteCondition<'_>) -> Result<ObjectWrite> {
            self.get("").await.map(|_| ObjectWrite::Written(None))
        }
        async fn put_file(&self, _: &str, _: &Path, _: u64) -> Result<ObjectWrite> {
            self.get("").await.map(|_| ObjectWrite::Written(None))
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
        set(MISSES);
        watched.get("key").await.unwrap();
        assert!(watched.silence().is_none());
        watched.get(ROOT_KEY).await.unwrap();
        assert!(watched.silence().is_some(), "without its root there is no archive");
        watched.get("key").await.unwrap();
        assert!(watched.silence().is_some(), "without an archive this object is missing as well");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_sign_in_is_no_answer_and_names_its_reason_until_something_else_is_known() {
        let archive = Arc::new(Archive(AtomicU8::new(ANSWERS)));
        let watched = Watched::new(archive.clone());
        let set = |state| archive.0.store(state, Ordering::SeqCst);
        let reason = || watched.silence().map(|silence| silence.sign_in);
        watched.get("key").await.unwrap();

        set(SIGNED_OUT);
        watched.put("key", vec![], WriteCondition::Absent).await.err().unwrap();
        assert_eq!(reason(), Some(Some("no token".into())), "the archive wasn't asked at all");
        set(HANGS);
        tokio::time::timeout(Duration::from_secs(30), watched.get("key")).await.err().unwrap();
        assert_eq!(reason(), Some(Some("no token".into())), "nothing new is known");
        set(REFUSES);
        watched.get("key").await.err().unwrap();
        assert_eq!(reason(), Some(None), "now it is the archive that doesn't answer");
        set(SIGNED_OUT);
        watched.get("key").await.err().unwrap();
        set(ANSWERS);
        watched.get("key").await.unwrap();
        assert_eq!(reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_request_says_nothing_unless_nobody_got_an_answer_for_a_while() {
        let archive = Arc::new(Archive(AtomicU8::new(HANGS)));
        let watched = Watched::new(archive.clone());
        let waits = |seconds| tokio::time::timeout(Duration::from_secs(seconds), watched.get("key"));
        waits(1).await.err().unwrap();
        assert!(watched.silence().is_none(), "dropped at once");

        let mut slow = watched.get("slow");
        tokio::time::timeout(Duration::from_secs(30), &mut slow).await.err().unwrap();
        archive.0.store(ANSWERS, Ordering::SeqCst);
        watched.get("key").await.unwrap();
        drop(slow);
        assert!(watched.silence().is_none(), "another request got an answer");

        archive.0.store(HANGS, Ordering::SeqCst);
        waits(30).await.err().unwrap();
        let silence = watched.silence().unwrap();
        waits(1).await.err().unwrap();
        assert_eq!(watched.silence().map(|now| now.last_asked), Some(silence.last_asked), "still the same silence");

        // Requests that leave together: the first gets its answer, and then the archive is gone.
        let mut behind = watched.get("behind");
        tokio::time::timeout(Duration::from_secs(1), &mut behind).await.err().unwrap();
        archive.0.store(ANSWERS, Ordering::SeqCst);
        watched.get("key").await.unwrap();
        assert!(watched.silence().is_none());
        tokio::time::timeout(Duration::from_secs(30), &mut behind).await.err().unwrap();
        drop(behind);
        assert!(watched.silence().is_some(), "nobody got an answer for half a minute");
    }
}
