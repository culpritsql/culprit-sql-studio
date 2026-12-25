//! The texts of what the poll had seen, read by the handles it had recorded.
//!
//! A session runs its next statement while somebody looks at it. The handle still stands for the one that the poll saw.
use super::super::{ActivityFrame, ActivityReader, ActivityRecord, RequestLocator, SqlServerSession};
use crate::request_work::{mssql_module, mssql_request_code};
use crate::statement_texts::{StatementText, WantedText, statement_texts};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, NativeIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_protocol::activity::{
    ChainAnswer, CodeContent, CodeIdentity, CodePhase, NativeSessionDetails, RequestCode, RequestPoint, RequestWork,
};

/// Enough for 4,096 characters of a statement. An incident shows no more.
const LARGEST_TEXT: u32 = 8 * 1024;

/// What the poll had recorded of one session of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedWork {
    pub key: ActivityKey,
    work: Work,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Statement(NativeIdentity),
    /// SQL Server had named the batch or the procedure, and no statement in it.
    Code(CodeIdentity),
    /// The session ran nothing. Its last request began and ended at these times.
    LastBatch {
        began: String,
        ended: String,
    },
}

impl RecordedWork {
    /// `None` if SQL Server had named nothing that can be looked up.
    pub fn of<Session: NativeSessionDetails, Lock>(row: &RequestPoint<Session, Lock>) -> Option<Self> {
        let work = match row.work() {
            RequestWork::Statement(statement) => Work::Statement(statement.clone()),
            RequestWork::Code(code) => Work::Code(code.clone()),
            RequestWork::Unnamed => {
                let (began, ended) = row.last_request()?;
                Work::LastBatch { began: began.into(), ended: ended.into() }
            }
        };
        Some(Self { key: row.key.clone(), work })
    }

    fn recorded(&self) -> RequestWork<'_> {
        match &self.work {
            Work::Statement(statement) => RequestWork::Statement(statement),
            Work::Code(code) => RequestWork::Code(code),
            Work::LastBatch { .. } => RequestWork::Unnamed,
        }
    }

    /// The row of the same request shows the text already, and it still ran the same.
    fn is_shown_by(&self, row: &ActivityRecord) -> bool {
        let named = self.recorded();
        named != RequestWork::Unnamed
            && row.facts.key == self.key
            && row.facts.work() == named
            && row.current_sql.text().is_some()
    }

    fn wanted(&self) -> Option<WantedText> {
        match &self.work {
            Work::Statement(statement) => WantedText::statement(statement, LARGEST_TEXT),
            // The text of a whole procedure says little about the one statement that waited.
            Work::Code(code) if self.is_module() => Some(WantedText::name(code)),
            Work::Code(code) => Some(WantedText::batch(code, LARGEST_TEXT)),
            Work::LastBatch { began, ended } => WantedText::last_batch(&self.key.session, began, ended, LARGEST_TEXT),
        }
    }

    /// The batch or the procedure that the handle stands for.
    fn code(&self) -> Option<RequestCode> {
        let locator = RequestLocator::of(self.recorded())?;
        mssql_request_code(&locator.handle, u32::try_from(locator.database).ok()?)
    }

    fn is_module(&self) -> bool {
        self.code().is_some_and(|code| matches!(code.content, CodeContent::Module { .. }))
    }

    fn answered(&self, answer: StatementText) -> ChainAnswer {
        let StatementText { text, module, code } = answer;
        let text = match text {
            Ok(text) => DefinitionPayload::sql_with_grammar(&text, &culprit_mssql_portable::GRAMMAR),
            Err(reason) => DefinitionPayload::Unavailable { reason },
        };
        let code = match (self.code().or(code.map(code_of)), &self.work) {
            (Some(RequestCode { identity, content: CodeContent::Module { object, .. }, phase }), _) => {
                Some(RequestCode { identity, content: mssql_module(object, module), phase })
            }
            // The batch around the statement wasn't asked for.
            (_, Work::Statement(_)) | (None, _) => None,
            (Some(code), Work::Code(_) | Work::LastBatch { .. }) => {
                Some(RequestCode { content: CodeContent::Batch { text: text.clone() }, ..code })
            }
        };
        // A whole batch or procedure isn't the statement.
        let statement = match &self.work {
            Work::Statement(_) => text,
            Work::Code(_) | Work::LastBatch { .. } => match text {
                DefinitionPayload::Unavailable { .. } => text,
                _ => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            },
        };
        ChainAnswer { statement, code, ..ChainAnswer::about(self.key.clone()) }
    }
}

fn code_of(identity: CodeIdentity) -> RequestCode {
    let database = identity.qualifier("database_id").and_then(|id| id.parse().ok());
    let named = database.and_then(|database| mssql_request_code(identity.handle(), database));
    // SQL Server keeps no plan for some statements, and their handle doesn't say what it stands for.
    named.unwrap_or(RequestCode { identity, content: CodeContent::Unknown, phase: CodePhase::Unknown })
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// One query for all of them, and none if the rows of this read already show what the poll saw. After a stop the
    /// connection is gone, so nothing more can be asked.
    pub(super) async fn recall(
        &mut self,
        recorded: &[RecordedWork],
        frame: &ActivityFrame,
    ) -> Result<(Vec<ChainAnswer>, Option<CollectionStop>)> {
        let shown = |work: &&RecordedWork| !frame.records.iter().any(|row| work.is_shown_by(row));
        let asked = recorded.iter().filter(shown).filter_map(|work| Some((work, work.wanted()?))).collect::<Vec<_>>();
        let wanted = asked.iter().map(|(_, wanted)| wanted.clone()).collect::<Vec<_>>();
        let (texts, stopped) = match statement_texts(&mut self.io, &wanted).await {
            Ok(found) => (found.texts, None),
            // SQL Server confirmed that it stopped, so what was read before still holds.
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::TimedOut => (
                vec![StatementText::missing(PayloadUnavailable::NotInTime); asked.len()],
                Some(CollectionStop::TimedOut),
            ),
            Err(error) => return Err(error),
        };
        let answers = asked.into_iter().zip(texts).map(|((work, _), text)| work.answered(text));
        Ok((answers.collect(), stopped))
    }
}

#[cfg(test)]
mod tests;
