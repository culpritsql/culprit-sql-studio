use super::{
    ActivityRequestFocus, IncidentJournal, Result,
    answer::{SourceReadOriginals, response::SourceReadResponse},
    invalid,
};
use culprit_mysql_knowledge::{facts::MysqlFact, source_question::MysqlQuestion};
use culprit_protocol::own_followups::{OwnAnswer, OwnAnswers};

mod metadata_locks;
pub use metadata_locks::MetadataLockContextAnswer;

pub type MysqlAnswer = culprit_mysql_knowledge::source_question::MysqlAnswer<crate::blocking::MetadataQueueEvidence>;
pub type MysqlPrerequisite = culprit_mysql_knowledge::source_question::MysqlPrerequisite<ActivityRequestFocus>;

impl OwnAnswers<IncidentJournal> for MysqlFact<(), (), ()> {
    type Answer = MysqlAnswer;

    fn answer(question: MysqlQuestion, _: &MysqlPrerequisite, read: SourceReadOriginals<'_>) -> Result<MysqlAnswer> {
        match question {
            MysqlQuestion::MetadataLockContext => {
                read.response.metadata_lock_answer().map(|answer| MysqlAnswer::MetadataLockContext(Box::new(answer)))
            }
        }
    }

    fn answered(answer: &MysqlAnswer) -> MysqlQuestion {
        answer.question()
    }
}

impl OwnAnswer<IncidentJournal> for MysqlAnswer {
    type Proof = MysqlPrerequisite;

    fn matches_participant(&self, _: &MysqlPrerequisite) -> bool {
        true
    }

    fn verify_reopened(&self, _: &MysqlPrerequisite, response: SourceReadResponse<'_>, complete: bool) -> Result<()> {
        let matches = response.matches_metadata_lock(self.metadata_lock(), complete)?;
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
