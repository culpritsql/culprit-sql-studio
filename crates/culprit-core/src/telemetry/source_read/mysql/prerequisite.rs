use super::DiagnosticEpisode;
use crate::telemetry::{ActivityRequestFocus, DiagnosticSignal};
use culprit_mysql_knowledge::source_question::MysqlMetadataLockFocus;
use culprit_mysql_knowledge::source_question::MysqlQuestion;

pub type MysqlPrerequisite = culprit_mysql_knowledge::source_question::MysqlPrerequisite<ActivityRequestFocus>;

pub(in crate::telemetry::source_read) trait MysqlPrerequisiteReceipts {
    fn is_valid_for(&self, question: MysqlQuestion) -> bool;
    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool;
}

impl MysqlPrerequisiteReceipts for MysqlPrerequisite {
    fn is_valid_for(&self, question: MysqlQuestion) -> bool {
        match (self, question) {
            (Self::ObservedMetadataLockWait { request }, MysqlQuestion::MetadataLockContext) => {
                request.is_metadata_lock_focus()
            }
        }
    }

    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match (&episode.signal, self, &episode.report) {
            (DiagnosticSignal::LockWait { key, .. }, Self::ObservedMetadataLockWait { request }, _) => {
                request.original.key == *key
                    && request.is_metadata_lock_focus()
                    && episode.matches_recorded_request_origin(request)
            }
            _ => false,
        }
    }
}
