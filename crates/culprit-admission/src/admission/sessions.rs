//! The sessions of a running operation, saved in its record while it still owns that record.
use super::*;
use culprit_protocol::lost_read::{RecordedSession, SessionJournal};
use std::sync::Weak;

impl SourceAdmission {
    /// Like `started`, for a provider that writes each new session to the returned journal. `idle` are the sessions that
    /// are open already, so a read on one of them needs no second write.
    pub async fn started_on(
        &self,
        observation_id: String,
        start: SourceAdmissionStart,
        idle: Vec<RecordedSession>,
    ) -> Result<Arc<dyn SessionJournal>> {
        let mut sessions = RecordedSessions { opening: u32::from(idle.is_empty()), ..Default::default() };
        idle.into_iter().for_each(|session| sessions.add(Some(session)));
        self.begin(observation_id, start, sessions.clone()).await?;
        Ok(Arc::new(OperationSessions {
            journal: Arc::downgrade(&self.journal),
            announced: AtomicBool::new(sessions.opening > 0),
            sessions: std::sync::Mutex::new(sessions),
        }))
    }

    /// What the record of a lost read says about its sessions.
    pub async fn lost_sessions(
        root: PathBuf,
        observation_id: &str,
    ) -> Result<Option<(SavedAdmissionTarget, RecordedSessions)>> {
        let id = observation_id.to_owned();
        tokio::task::spawn_blocking(move || {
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
                tokio::task::spawn_blocking(move || journal.write(work)).await.map_err(|_| storage())?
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
}

impl OperationSessions {
    fn sessions(&self) -> std::sync::MutexGuard<'_, RecordedSessions> {
        self.sessions.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    async fn save(&self, change: impl FnOnce(&mut RecordedSessions)) -> Result<()> {
        // The operation is over, so nothing may start in its name.
        let mut journal = self.journal.upgrade().ok_or_else(storage)?.lock_owned().await;
        let Work::Started { observation_id, start, since, .. } = journal.work.clone() else { return Err(storage()) };
        let mut sessions = self.sessions().clone();
        change(&mut sessions);
        let work = Work::Started { observation_id, start, sessions: sessions.clone(), since };
        tokio::task::spawn_blocking(move || journal.write(work)).await.map_err(|_| storage())??;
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
        self.save(|sessions| {
            sessions.opening = sessions.opening.saturating_sub(1);
            sessions.add(session);
        })
        .await
    }
    fn names(&self, session: &RecordedSession) -> bool {
        self.sessions().known.contains(session)
    }
    fn lock(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(self.journal.upgrade()?)
    }
}
