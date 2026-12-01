use super::*;
mod metadata_locks;
pub(super) fn append(
    originals: &[&dyn OriginalProjection],
    value: &MysqlAnswer,
    followup: &mut Explanation,
) -> Result<()> {
    match value {
        MysqlAnswer::MetadataLockContext(answer) => metadata_locks::append(originals, answer, followup),
    }
}
