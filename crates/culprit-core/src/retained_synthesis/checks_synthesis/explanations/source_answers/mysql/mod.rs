use super::*;
use crate::evidence::NativeProjection;
mod metadata_locks;

fn note_missing(explanation: &mut Explanation) {
    explanation.limitations.push(crate::t!("view.metadata_queue.candidate.missing"));
}

impl MysqlAnswer {
    pub(super) fn append_retained(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        roster: Option<&Roster>,
        followup: &mut Explanation,
    ) -> Result<()> {
        match self {
            MysqlAnswer::MetadataLockContext(answer) => metadata_locks::append(original, answer, roster, followup),
        }
    }

    pub(super) fn note_missing_retained(&self, explanation: &mut Explanation) {
        match self {
            MysqlAnswer::MetadataLockContext(_) => note_missing(explanation),
        }
    }
}
