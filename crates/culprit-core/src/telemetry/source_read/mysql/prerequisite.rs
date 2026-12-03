use super::*;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MysqlPrerequisite {
    ObservedMetadataLockWait { request: Box<ActivityRequestFocus> },
}

impl MysqlPrerequisite {
    pub(in crate::telemetry::source_read) fn is_valid_for(&self, question: MysqlQuestion) -> bool {
        match (self, question) {
            (Self::ObservedMetadataLockWait { request }, MysqlQuestion::MetadataLockContext) => {
                request.is_metadata_lock_focus()
            }
        }
    }
}

impl MysqlPrerequisite {
    pub(in crate::telemetry::source_read) fn request(&self) -> &ActivityRequestFocus {
        match self {
            Self::ObservedMetadataLockWait { request } => request,
        }
    }
}

impl MysqlPrerequisite {
    pub(in crate::telemetry::source_read) fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match (&episode.signal, self, &episode.report) {
            (DiagnosticSignal::LockWait { key }, Self::ObservedMetadataLockWait { request }, _) => {
                request.original.key == *key
                    && request.is_metadata_lock_focus()
                    && episode.matches_recorded_request_origin(request)
            }
            _ => false,
        }
    }
}

impl MysqlPrerequisite {
    pub(in crate::telemetry::source_read) fn matches_capture_scope(
        &self,
        focus: &SourceReadFocus,
        scope: &crate::facts::EngineFact,
    ) -> bool {
        scope.metadata_lock_context().is_some_and(|result| focus.metadata_lock_request() == Some(&result.request.focus))
    }
}

impl MysqlQuestion {
    pub(in crate::telemetry::source_read) fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>> {
        match self {
            Self::MetadataLockContext => SourceReadFocus::from_metadata_lock_activity(episode, source, reference, row),
        }
    }
}
