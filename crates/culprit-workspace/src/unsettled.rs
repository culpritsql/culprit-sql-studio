//! Which reads may still run on their server. The record that is written before every read decides, for all of them.
use crate::{Workspace, connection::SavedRoute, source_operation::OperationRoute};
use culprit_admission::{SourceAdmission, SourceAdmissionScope, Unfinished, UnfinishedRecord, UnreadableFile};
use culprit_model::{ErrorDetail, Result, error_detail::CollectionStop};
use culprit_native_collector::collector::{
    fleet::{UnsettledRead, UnsettledReads},
    outbox::UnsettledCapture,
    service::UnreadableRecord,
};
use culprit_protocol::{
    SavedAdmissionTarget,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSessions},
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// For the credentials. The questions have limits of their own.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// One asks, and the other one shows that the answer contains other sessions.
const QUESTION_CONNECTIONS: u32 = 2;

/// Another process may look at the record at the same moment.
async fn when_free<F: Future<Output = Result<()>>>(change: impl Fn() -> F) -> Result<()> {
    for _ in 0..10 {
        match change().await {
            Err(error) if error.detail == Some(ErrorDetail::SourceAdmissionBusy) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            settled => return settled,
        }
    }
    change().await
}

async fn record(root: &Path, target: &SavedAdmissionTarget, read: &str, sessions: &RecordedSessions) -> Result<()> {
    when_free(|| SourceAdmission::set_lost_sessions(root.into(), target, read, sessions)).await
}

impl Workspace {
    pub(crate) async fn unsettled_reads_of(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        let root = self.collection_admission_path();
        let Unfinished { records, unreadable } = SourceAdmission::unfinished_records(root.clone()).await?;
        let mut reads = Vec::new();
        for UnfinishedRecord { record, owned, sessions } in records {
            let (Some(observation_id), Some(target)) = (record.status.observation_id, record.original_target) else {
                continue;
            };
            reads.push(UnsettledRead {
                connection: self.current_name(&target.route.connection_id, target.route.name)?,
                observation_id,
                started_unix_seconds: record.recorded_at_unix_seconds,
                owned,
                unreadable: None,
                sessions,
            });
        }
        for capture in captures {
            if reads.iter().any(|read| read.observation_id == capture.observation_id) {
                continue;
            }
            let scope = capture.saved_id.as_deref().map(SourceAdmissionScope::saved);
            let bad = unreadable.iter().find(|file| file.scope.is_some() && file.scope == scope);
            let unreadable = match (bad, &scope) {
                (Some(file), _) => Some(file.path.clone()),
                (None, Some(scope)) if SourceAdmission::is_recorded(root.clone(), scope.clone()).await? => continue,
                (None, _) => self.restore_record(capture).await?,
            };
            let connection = match &capture.saved_id {
                Some(id) => self.current_name(id, capture.connection.clone())?,
                None => capture.connection.clone(),
            };
            let observation_id = capture.observation_id.clone();
            reads.push(UnsettledRead {
                connection,
                observation_id,
                started_unix_seconds: None,
                owned: false,
                unreadable,
                // Without a record nobody knows what its server confirmed.
                sessions: RecordedSessions::unnamed(),
            });
        }
        let unreadable = self.unexplained(unreadable, &reads)?;
        Ok(UnsettledReads { reads, unreadable })
    }

    /// A connection may have a new name since its read. One that was removed keeps its name for a successor.
    fn current_name(&self, id: &str, name: String) -> Result<String> {
        Ok(self.store.find_by_id(id)?.map_or(name, |(current, _)| current))
    }

    /// Each of these refuses its own connection when that is read next, so nothing else has to wait for it.
    fn unexplained(&self, files: Vec<UnreadableFile>, reads: &[UnsettledRead]) -> Result<Vec<UnreadableRecord>> {
        let explained = |file: &UnreadableFile| reads.iter().any(|read| read.unreadable.as_ref() == Some(&file.path));
        let files = files.into_iter().filter(|file| !explained(file)).collect::<Vec<_>>();
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let saved = self.store.list()?;
        let record = |UnreadableFile { scope, path }| {
            let owner = saved.iter().find(|(_, row)| scope == Some(SourceAdmissionScope::saved(&row.id)));
            UnreadableRecord { connection: owner.map(|(name, _)| name.clone()), file: path }
        };
        Ok(files.into_iter().map(record).collect())
    }

    /// Ask the server that ran it. The answer that a read has ended does what a person does with
    /// `collect admission acknowledge`.
    pub(crate) async fn ask_about_lost_read(&self, observation_id: &str) -> ReadEnd {
        match self.try_ask(observation_id).await {
            Ok(end) => end,
            // A read in this process keeps its record locked until it has ended.
            Err(error) if error.detail == Some(ErrorDetail::SourceAdmissionBusy) => ReadEnd::Running,
            // Only the workspace's own files end up here. The other servers don't depend on them.
            Err(_) => ReadEnd::Unknown(EndUnknown::Unrecorded),
        }
    }

    /// The runner has waited until the time limit of each of these sessions has ended its statement for certain. The
    /// record has to name the same statements as when the wait began.
    pub(crate) async fn lost_read_ended_by_time(
        &self,
        observation_id: &str,
        sessions: &RecordedSessions,
    ) -> Result<bool> {
        let recorded = SourceAdmission::lost_sessions(self.collection_admission_path(), observation_id).await?;
        let unchanged = recorded.is_some_and(|(_, recorded)| recorded.same_statements(sessions));
        if !unchanged || sessions.longest_statement().is_none() {
            return Ok(false);
        }
        when_free(|| self.acknowledge_collection_quiescence(observation_id)).await?;
        Ok(true)
    }

    async fn try_ask(&self, observation_id: &str) -> Result<ReadEnd> {
        let root = self.collection_admission_path();
        let Some((target, sessions)) = SourceAdmission::lost_sessions(root.clone(), observation_id).await? else {
            return Ok(ReadEnd::Unknown(EndUnknown::Unrecorded));
        };
        let connections = self.connections();
        let unchanged = |route: &SavedRoute| route.revision == target.route.revision;
        let Some(route) = connections.route_by_id(&target.route.connection_id)?.filter(unchanged) else {
            // The connection was removed, or it may lead to another server now.
            return Ok(ReadEnd::Unknown(EndUnknown::OtherProcess));
        };
        // If the collector dies while it asks, the connections of the question have to end as well.
        let mut asking = sessions.clone();
        asking.opening = asking.opening.saturating_add(QUESTION_CONNECTIONS);
        record(&root, &target, observation_id, &asking).await?;
        let logins = connections.logins_of(&route);
        let check = self.check_sessions(&route.for_collection(), &sessions).await;
        let mut left = sessions;
        left.extend(RecordedSessions {
            known: check.lost.known.into_iter().filter_map(|session| logins.confirm(Some(session))).collect(),
            ..check.lost
        });
        record(&root, &target, observation_id, &left).await?;
        if check.end == ReadEnd::Ended {
            when_free(|| self.acknowledge_collection_quiescence(observation_id)).await?;
        }
        Ok(check.end)
    }

    async fn check_sessions(&self, route: &SavedRoute, sessions: &RecordedSessions) -> ReadCheck {
        let connections = self.connections();
        let provider = connections.provider_at_route_in(route, self.roster());
        let Ok(Ok(provider)) = tokio::time::timeout(OPEN_TIMEOUT, provider).await else {
            return ReadCheck::unknown(EndUnknown::NoAnswer);
        };
        match provider.telemetry() {
            Ok(telemetry) => telemetry.check_lost_read(sessions).await,
            Err(_) => ReadCheck::unknown(EndUnknown::Unsupported),
        }
    }

    /// The queue remembers a read and the workspace lost its record. Write it again, so the one command that
    /// acknowledges a read works for this one too. The answer is the file, if nobody can write it.
    async fn restore_record(&self, capture: &UnsettledCapture) -> Result<Option<PathBuf>> {
        let Some(id) = &capture.saved_id else { return Ok(None) };
        let Some(route) = self.connections().route_by_id(id)? else { return Ok(None) };
        let scope = SourceAdmissionScope::saved(&route.stored.id);
        let root = self.collection_admission_path();
        let file = scope.record_file(&root);
        let restored = match SourceAdmission::acquire(root, scope).await {
            Ok(owner) => owner.started(capture.observation_id.clone(), OperationRoute::saved(&route).start()).await,
            Err(error) => Err(error),
        };
        let Err(error) = restored else { return Ok(None) };
        // The connection already waits for another read, or one is running right now. The next check tries again.
        let later = error.detail == Some(ErrorDetail::SourceAdmissionBusy)
            || CollectionStop::from_error(&error) == CollectionStop::CancellationUnconfirmed;
        Ok((!later).then_some(file))
    }
}

#[cfg(test)]
mod real_server;
#[cfg(test)]
mod tests;
