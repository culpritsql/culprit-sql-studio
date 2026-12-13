use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadOriginals,
};
use crate::telemetry::DiagnosticEpisode;
use culprit_mysql_knowledge::source_question::MysqlQuestion;

pub(super) trait MysqlQuestionReceipts {
    fn answer(self, originals: &SourceReadOriginals<'_>) -> Result<MysqlAnswer>;
    fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>>;
}

impl MysqlQuestionReceipts for MysqlQuestion {
    fn answer(self, originals: &SourceReadOriginals<'_>) -> Result<MysqlAnswer> {
        match self {
            Self::MetadataLockContext => reopen_mysql_metadata_lock_answer(
                originals.focus,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            )
            .map(|answer| MysqlAnswer::MetadataLockContext(Box::new(answer))),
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
