//! Which reads may still run on their server. The record that is written before every read decides, for all of them.
use crate::{Workspace, source_operation::OperationRoute};
use culprit_admission::{SourceAdmission, SourceAdmissionScope, Unfinished, UnfinishedRecord, UnreadableFile};
use culprit_model::{ErrorDetail, Result, error_detail::CollectionStop};
use culprit_native_collector::collector::{
    fleet::{UnsettledRead, UnsettledReads},
    outbox::UnsettledCapture,
    service::UnreadableRecord,
};
use std::path::PathBuf;

impl Workspace {
    pub(crate) async fn unsettled_reads_of(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        let root = self.collection_admission_path();
        let Unfinished { records, unreadable } = SourceAdmission::unfinished_records(root.clone()).await?;
        let mut reads = Vec::new();
        for UnfinishedRecord { record, owned } in records {
            let (Some(observation_id), Some(target)) = (record.status.observation_id, record.original_target) else {
                continue;
            };
            reads.push(UnsettledRead {
                connection: self.current_name(&target.route.connection_id, target.route.name)?,
                observation_id,
                started_unix_seconds: record.recorded_at_unix_seconds,
                owned,
                unreadable: None,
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
