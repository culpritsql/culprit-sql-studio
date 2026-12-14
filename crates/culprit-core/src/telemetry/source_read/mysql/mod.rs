use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus,
    answer::response::SourceReadResponse,
};
use crate::telemetry::DiagnosticEpisode;
use culprit_mysql_knowledge::source_question::MysqlQuestion;

impl SourceReadResponse<'_> {
    pub(super) fn mysql_answer(self, question: MysqlQuestion) -> Result<MysqlAnswer> {
        match question {
            MysqlQuestion::MetadataLockContext => {
                self.metadata_lock_answer().map(|answer| MysqlAnswer::MetadataLockContext(Box::new(answer)))
            }
        }
    }
}

mod metadata_locks;
pub use metadata_locks::MetadataLockContextAnswer;

pub type MysqlAnswer = culprit_mysql_knowledge::source_question::MysqlAnswer<crate::blocking::MetadataQueueEvidence>;

mod prerequisite;
pub use prerequisite::MysqlPrerequisite;
pub(super) use prerequisite::MysqlPrerequisiteReceipts;
