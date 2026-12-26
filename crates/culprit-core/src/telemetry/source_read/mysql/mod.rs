use super::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord,
    IncidentJournal, Result, VerifiedRead, invalid,
};
use crate::facts::MysqlFact;
pub use culprit_mysql_knowledge::source_question::MysqlAnswer;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_protocol::own_followups::{FreshRead, Nomination, OwnAnswers};

mod metadata_locks;
pub use metadata_locks::MetadataLockContextAnswer;

pub type MysqlPrerequisite = culprit_mysql_knowledge::source_question::MysqlPrerequisite<ActivityRequestFocus>;

impl OwnAnswers<IncidentJournal> for MysqlFact {
    type Answer = MysqlAnswer;

    fn answer(
        question: MysqlQuestion,
        _: &MysqlPrerequisite,
        read: FreshRead<'_, IncidentJournal>,
    ) -> Result<MysqlAnswer> {
        match question {
            MysqlQuestion::MetadataLockContext => {
                metadata_locks::answer(read.read).map(|answer| MysqlAnswer::MetadataLockContext(Box::new(answer)))
            }
        }
    }

    fn answered(answer: &MysqlAnswer) -> MysqlQuestion {
        answer.question()
    }

    fn matches_participant(_: &MysqlAnswer, _: &MysqlPrerequisite) -> bool {
        true
    }

    fn verify_reopened(
        answer: &MysqlAnswer,
        _: &MysqlPrerequisite,
        read: VerifiedRead<'_>,
        complete: bool,
    ) -> Result<()> {
        let matches = metadata_locks::matches(read, answer.metadata_lock(), complete)?;
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    fn continues(
        _: MysqlQuestion,
        _: &[(&MysqlPrerequisite, &MysqlAnswer)],
        _: &DiagnosticEpisode,
        _: &CollectionDescription,
        _: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MysqlPrerequisite>>> {
        Ok(None)
    }

    fn follows(_: &MysqlPrerequisite, _: &[(&MysqlPrerequisite, &MysqlAnswer)]) -> bool {
        true
    }

    fn is_due(_: &MysqlPrerequisite, _: &[(&MysqlPrerequisite, &MysqlAnswer)], _: u32) -> bool {
        true
    }

    fn input_from<'a>(_: &MysqlPrerequisite, _: &'a MysqlAnswer) -> Option<&'a DiagnosticEvidenceRef> {
        None
    }
}
