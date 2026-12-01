use super::*;
pub const MYSQL_METADATA_LOCK_CONTEXT_SOURCE: &str = "mysql-metadata-lock-context";
source_questions!(MysqlQuestion,
    MetadataLockContext => (9, Local, None, Some(MYSQL_METADATA_LOCK_CONTEXT_SOURCE), true, None),
);

mod metadata_locks;
pub use metadata_locks::*;

mod answers;
pub use answers::MysqlAnswer;

mod prerequisite;
pub use prerequisite::MysqlPrerequisite;
