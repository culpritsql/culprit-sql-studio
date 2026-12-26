//! The question that a capture of MySQL names.

use super::MysqlQuestion;
use crate::facts::MysqlFact;
use culprit_protocol::own_datasets::{AskedQuestion, OwnQuestionScopes};

impl<Row, Read, Focus> OwnQuestionScopes for MysqlFact<Row, Read, Focus> {
    /// The read for a metadata lock writes down whose wait it was asked about. The question alone would lose that.
    fn scope(_: AskedQuestion<MysqlQuestion>) -> Option<Self> {
        None
    }

    fn asked(&self) -> Option<AskedQuestion<MysqlQuestion>> {
        let Self::MetadataLockContextScope(_) = self else { return None };
        Some(AskedQuestion::Own(MysqlQuestion::MetadataLockContext))
    }

    fn is_urgent(_: AskedQuestion<MysqlQuestion>) -> bool {
        false
    }
}
