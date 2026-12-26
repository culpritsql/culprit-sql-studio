//! The sessions of a running operation, saved in its record while it still owns that record.
use super::*;
use culprit_protocol::lost_read::{RecordedSession, SessionJournal, StatementKind};
use std::{sync::Weak, time::Duration};
use tokio::time::Instant;

/// The last logins to one server, since this process started, that were answered with the ID of the session that then
/// read. A proxy counts its connections itself: one ID can be equal by chance, but hardly several in a row.
#[derive(Default)]
pub struct EqualLogins(std::sync::Mutex<Vec<u64>>);

impl EqualLogins {
    const IN_A_ROW: usize = 3;

    /// Leaves the session its limit only if no proxy can stand between it and the login. Behind one, the session that
    /// confirmed the limit may not be the one that runs the read.
    pub fn confirm(&self, session: Option<RecordedSession>) -> Option<RecordedSession> {
        let mut last = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(session) = session else {
            last.clear();
            return None;
        };
        let Some(limit) = session.limit() else { return Some(session) };
        last.retain(|id| *id != limit.session);
        last.push(limit.session);
        let surplus = last.len().saturating_sub(Self::IN_A_ROW);
        last.drain(..surplus);
        let direct = last.len() == Self::IN_A_ROW;
        Some(session.with_limit(direct.then_some(limit)))
    }
}

impl SourceAdmission {
    /// Like `started`, for a provider that writes each new session to the returned journal. `idle` are the sessions that
    /// are open already, so a read on one of them needs no second write.
    pub async fn started_on(
        &self,
        observation_id: String,
        start: SourceAdmissionStart,
        idle: Vec<RecordedSession>,
        logins: Arc<EqualLogins>,
    ) -> Result<Arc<dyn SessionJournal>> {
        let mut sessions = RecordedSessions { opening: u32::from(idle.is_empty()), ..Default::default() };
        idle.into_iter().for_each(|session| sessions.add(Some(session)));
        self.begin(observation_id, start, sessions.clone()).await?;
        Ok(Arc::new(OperationSessions {
            journal: Arc::downgrade(&self.journal),
            announced: AtomicBool::new(sessions.opening > 0),
            sessions: std::sync::Mutex::new(sessions),
            logins,
            waited: Waited::default(),
        }))
    }

    /// What the record of a lost read says about its sessions.
    pub async fn lost_sessions(
        root: PathBuf,
        observation_id: &str,
    ) -> Result<Option<(SavedAdmissionTarget, RecordedSessions)>> {
        let id = observation_id.to_owned();
        crate::disk::run(move || {
            Ok(scan(&root)?.0.into_iter().find_map(|(_, record)| match record.work {
                Work::Started { observation_id, start, sessions, .. } if observation_id == id => {
                    start.saved_target().cloned().map(|target| (target, sessions))
                }
                _ => None,
            }))
        })
        .await
        .map_err(|_| storage())?
    }

    /// The question about a lost read has connections of its own. While they may be open, they have to end too.
    pub async fn set_lost_sessions(
        root: PathBuf,
        target: &SavedAdmissionTarget,
        observation_id: &str,
        sessions: &RecordedSessions,
    ) -> Result<()> {
        let owner = Self::open(root, SourceAdmissionScope::saved(&target.route.connection_id)).await?;
        let mut journal = owner.journal.lock_owned().await;
        match journal.work.clone() {
            Work::Started { observation_id: pending, start, since, .. } if pending == observation_id => {
                let work = Work::Started { observation_id: pending, start, sessions: sessions.clone(), since };
                crate::disk::run(move || journal.write(work)).await.map_err(|_| storage())?
            }
            _ => Err(wrong_observation()),
        }
    }
}

struct OperationSessions {
    /// Not an owner: a provider outlives the operations that it reads for.
    journal: Weak<Mutex<Journal>>,
    sessions: std::sync::Mutex<RecordedSessions>,
    /// The record already says that one connection is opening.
    announced: AtomicBool,
    logins: Arc<EqualLogins>,
    waited: Waited,
}

/// The time of all writes that have ended, and since when others are on their way.
#[derive(Default)]
struct Waited(std::sync::Mutex<(Duration, Option<(u32, Instant)>)>);

impl Waited {
    fn change(&self, change: impl FnOnce(&mut Duration, &mut Option<(u32, Instant)>)) {
        let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let (ended, running) = &mut *state;
        change(ended, running);
    }
    fn so_far(&self) -> Duration {
        let mut so_far = Duration::ZERO;
        self.change(|ended, running| so_far = *ended + running.map_or(Duration::ZERO, |(_, since)| since.elapsed()));
        so_far
    }
    /// Counts until the guard goes, also when nobody waits for the end.
    fn begin(&self) -> Waiting<'_> {
        self.change(|_, running| match running {
            Some((writes, _)) => *writes += 1,
            None => *running = Some((1, Instant::now())),
        });
        Waiting(self)
    }
}

struct Waiting<'a>(&'a Waited);
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.change(|ended, running| match running {
            Some((writes @ 2.., _)) => *writes -= 1,
            _ => *ended += running.take().map_or(Duration::ZERO, |(_, since)| since.elapsed()),
        });
    }
}

impl OperationSessions {
    fn sessions(&self) -> std::sync::MutexGuard<'_, RecordedSessions> {
        self.sessions.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    async fn save(&self, change: impl FnOnce(&mut RecordedSessions)) -> Result<()> {
        let _waiting = self.waited.begin();
        // The operation is over, so nothing may start in its name.
        let mut journal = self.journal.upgrade().ok_or_else(storage)?.lock_owned().await;
        let Work::Started { observation_id, start, since, .. } = journal.work.clone() else { return Err(storage()) };
        let mut sessions = self.sessions().clone();
        change(&mut sessions);
        let work = Work::Started { observation_id, start, sessions: sessions.clone(), since };
        crate::disk::run(move || journal.write(work)).await.map_err(|_| storage())??;
        // Only what is saved may be read on. The journal's lock keeps two changes apart.
        *self.sessions() = sessions;
        Ok(())
    }
}

#[async_trait::async_trait]
impl SessionJournal for OperationSessions {
    async fn opening(&self) -> Result<()> {
        if self.announced.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        self.save(|sessions| sessions.opening += 1).await
    }
    async fn opened(&self, session: Option<RecordedSession>) -> Result<()> {
        let session = self.logins.confirm(session);
        self.save(|sessions| {
            sessions.opening = sessions.opening.saturating_sub(1);
            sessions.add(session);
        })
        .await
    }
    async fn sending(&self, session: &RecordedSession, kind: StatementKind) -> Result<()> {
        if self.sessions().clone().send(session, kind) {
            self.save(|sessions| _ = sessions.send(session, kind)).await?;
        }
        Ok(())
    }
    /// The record goes on saying that the connection is opening, so only an answer of the server or an acknowledgement
    /// ends the hold. A login confirms no limit, and time may end only what has one. A question about a lost read counts
    /// its failed logins instead, because it must not take the limit from the read that it asks about.
    fn login_failed(&self) {}
    fn names(&self, session: &RecordedSession) -> bool {
        self.sessions().names(session)
    }
    fn lock(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(self.journal.upgrade()?)
    }
    fn waited(&self) -> Duration {
        self.waited.so_far()
    }
}
