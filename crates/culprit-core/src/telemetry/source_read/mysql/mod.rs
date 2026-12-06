use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadOriginals,
};
use crate::telemetry::DiagnosticEpisode;
pub use culprit_mysql_knowledge::source_question::{MYSQL_METADATA_LOCK_CONTEXT_SOURCE, MysqlQuestion};

pub(super) trait MysqlQuestionReceipts {
    fn complete(self, episode: &DiagnosticEpisode, originals: &SourceReadOriginals<'_>) -> Result<DiagnosticEpisode>;
    fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>>;
}

impl MysqlQuestionReceipts for MysqlQuestion {
    fn complete(self, episode: &DiagnosticEpisode, originals: &SourceReadOriginals<'_>) -> Result<DiagnosticEpisode> {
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

    fn nominate_followup(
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

mod metadata_locks;
pub use metadata_locks::{MetadataLockContextAnswer, reopen_mysql_metadata_lock_answer};

pub type MysqlAnswer = culprit_mysql_knowledge::source_question::MysqlAnswer<crate::blocking::MetadataQueueEvidence>;

mod prerequisite;
pub use prerequisite::MysqlPrerequisite;
pub(super) use prerequisite::MysqlPrerequisiteReceipts;
