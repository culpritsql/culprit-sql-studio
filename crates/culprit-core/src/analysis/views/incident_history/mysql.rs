use super::*;
pub(super) fn append(answer: &MysqlAnswer, reasons: &mut Vec<String>) {
    match answer {
        MysqlAnswer::MetadataLockContext(_) => reasons.push(t!("view.metadata_queue.candidate.recorded")),
    }
}
