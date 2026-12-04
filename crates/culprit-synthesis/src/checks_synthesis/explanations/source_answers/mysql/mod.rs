use super::*;
use culprit_core::evidence::NativeProjection;
mod metadata_locks;

pub(super) fn note_missing_answer(value: &MysqlAnswer, explanation: &mut Explanation) {
    match value {
        MysqlAnswer::MetadataLockContext(_) => note_missing(explanation),
    }
}

fn note_missing(explanation: &mut Explanation) {
    explanation.limitations.push(culprit_core::t!("view.metadata_queue.candidate.missing"));
}

pub(super) fn append(
    original: &dyn OriginalProjection<NativeProjection>,
    value: &MysqlAnswer,
    roster: Option<&Roster>,
    followup: &mut Explanation,
) -> Result<()> {
    match value {
        MysqlAnswer::MetadataLockContext(answer) => metadata_locks::append(original, answer, roster, followup),
    }
}
