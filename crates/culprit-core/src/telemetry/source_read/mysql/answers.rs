use super::*;

native_answers!(MysqlAnswer, MysqlQuestion,
    MetadataLockContext(MetadataLockContextAnswer) => MetadataLockContext,
);

impl MysqlAnswer {
    pub(in crate::telemetry::source_read) fn matches_participant(&self, focus: &SourceReadFocus) -> bool {
        match self {
            Self::MetadataLockContext(answer) => answer.matches_prerequisite(&focus.prerequisite),
        }
    }
}

impl MysqlQuestion {
    pub(in crate::telemetry::source_read) fn complete(
        self,
        episode: &DiagnosticEpisode,
        originals: &SourceReadOriginals<'_>,
    ) -> Result<DiagnosticEpisode> {
        match self {
            Self::MetadataLockContext => episode.complete_metadata_lock_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
        }
    }
}

#[cfg(feature = "telemetry")]
impl MysqlAnswer {
    pub(crate) fn history_reason(&self) -> String {
        match self {
            Self::MetadataLockContext(_) => culprit_mysql_knowledge::incident_history::metadata_lock_context(),
        }
    }
}
