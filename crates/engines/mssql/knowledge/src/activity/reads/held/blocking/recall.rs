//! The texts of what the poll had seen, read by the handles it had recorded.
//!
//! A session runs its next statement while somebody looks at it. The handle still stands for the one that the poll saw.
use super::super::{ActivityFrame, ActivityReader, ActivityRecord, RequestLocator, SqlServerSession};
use crate::request_work::{asked_texts::AskedTexts, mssql_module, mssql_request_code};
use crate::statement_texts::{StatementText, WantedText, statement_texts};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, NativeIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_protocol::activity::{
    ChainAnswer, ChainMember, CodeContent, CodeIdentity, CodePhase, MissingReason, RequestCode, RequestWork,
};
use std::collections::BTreeSet;

/// Enough for 4,096 characters of a statement. An incident shows no more.
const LARGEST_TEXT: u32 = 8 * 1024;

/// What the poll had recorded of one session of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedWork {
    asked: ChainMember,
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
    pub fn of(asked: &ChainMember) -> Option<Self> {
        let work = match asked.work() {
            RequestWork::Statement(statement) => Work::Statement(statement.clone()),
            RequestWork::Code(code) => Work::Code(code.clone()),
            RequestWork::Unnamed => {
                let (began, ended) = asked.last_request()?;
                Work::LastBatch { began: began.into(), ended: ended.into() }
            }
        };
        Some(Self { asked: asked.clone(), work })
    }

    pub(crate) fn key(&self) -> &ActivityKey {
        &self.asked.key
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
            && row.facts.key == self.asked.key
            && row.facts.work() == named
            && row.current_sql.text().is_some()
    }

    fn wanted(&self) -> Option<WantedText> {
        match &self.work {
            Work::Statement(statement) => WantedText::statement(statement, LARGEST_TEXT),
            // The text of a whole procedure says little about the one statement that waited.
            Work::Code(code) if self.is_module() => Some(WantedText::name(code)),
            Work::Code(code) => Some(WantedText::batch(code, LARGEST_TEXT)),
            Work::LastBatch { began, ended } => {
                WantedText::last_batch(&self.asked.key.session, began, ended, LARGEST_TEXT)
            }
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
        let code = match &self.work {
            Work::Statement(statement) => {
                RequestLocator::from_identity(statement).and_then(|ran| ran.module_around(module))
            }
            Work::Code(_) | Work::LastBatch { .. } => {
                self.code().or(code.map(code_of)).map(|code| match code.content {
                    CodeContent::Module { object, .. } => RequestCode { content: mssql_module(object, module), ..code },
                    _ => RequestCode { content: CodeContent::Batch { text: text.clone() }, ..code },
                })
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
        ChainAnswer { statement, code, ..ChainAnswer::about(&self.asked) }
    }
}

fn code_of(identity: CodeIdentity) -> RequestCode {
    let database = identity.qualifier("database_id").and_then(|id| id.parse().ok());
    let named = database.and_then(|database| mssql_request_code(identity.for_the_server(), database));
    // SQL Server keeps no plan for some statements, and their handle doesn't say what it stands for.
    named.unwrap_or(RequestCode { identity, content: CodeContent::Unknown, phase: CodePhase::Unknown })
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// The texts of the rows in `shown` and of what the poll had recorded. Whatever a row shows by itself needs no other
    /// answer. Returns why the texts are missing.
    pub(super) async fn read_texts(
        &mut self,
        frame: &mut ActivityFrame,
        shown: &BTreeSet<ActivityKey>,
        recorded: &[RecordedWork],
    ) -> Result<(Vec<ChainAnswer>, Option<MissingReason>)> {
        let (answers, failed) = self.read_every_text(frame, shown, recorded).await?;
        let needed = answers.into_iter().filter(|(work, _)| !frame.records.iter().any(|row| work.is_shown_by(row)));
        Ok((needed.map(|(_, answer)| answer).collect(), failed))
    }

    /// What everybody ran whom a question names, and the rows in `shown`. SQL Server can name the statements of those who
    /// have gone on as well. It's one query for all of them. `None` if the question names nobody.
    pub(in crate::activity::reads::held) async fn read_asked_texts(
        &mut self,
        frame: &mut ActivityFrame,
        shown: &BTreeSet<ActivityKey>,
        ran: Option<&[RecordedWork]>,
    ) -> Result<Option<AskedTexts>> {
        let connection = self.connection_generation();
        let (answers, failed) = self.read_every_text(frame, shown, ran.unwrap_or_default()).await?;
        // The rest of the question and the last look at the server need the same session.
        if failed == Some(MissingReason::NotInTime) && !self.still_holds(connection) {
            return Err(CollectionStop::TimedOut.error());
        }
        let answers = answers.into_iter().map(|(_, answer)| answer).collect();
        Ok(ran.map(|_| AskedTexts::new(answers, failed)))
    }

    /// The same with an answer for everything that the poll had recorded. It's one query, and none if there is nothing to
    /// ask for.
    async fn read_every_text<'r>(
        &mut self,
        frame: &mut ActivityFrame,
        shown: &BTreeSet<ActivityKey>,
        recorded: &'r [RecordedWork],
    ) -> Result<(Vec<(&'r RecordedWork, ChainAnswer)>, Option<MissingReason>)> {
        let of_rows = self.wanted_texts(frame, shown, false, self.options.budget.max_sql_bytes)?;
        let (rows, mut wanted): (Vec<_>, Vec<_>) = of_rows.into_iter().unzip();
        let asked = ask_for(recorded, &mut wanted);
        let read = statement_texts(&mut self.io, &wanted).await?;
        for (&row, text) in rows.iter().zip(&read.texts) {
            frame.records[row].take_text(text.clone());
        }
        let answers = asked.into_iter().map(|(work, at)| (work, work.answered(read.texts[at].clone())));
        Ok((answers.collect(), read.failed))
    }

    /// The same for a question that has no rows of its own. It is the last thing that the question asks, so whatever goes
    /// wrong with it costs only the texts.
    pub(in crate::activity::reads::held) async fn read_recorded_texts(
        &mut self,
        recorded: &[RecordedWork],
    ) -> Result<(Vec<ChainAnswer>, Option<MissingReason>)> {
        let mut wanted = Vec::new();
        let asked = ask_for(recorded, &mut wanted);
        let read = statement_texts(&mut self.io, &wanted).await?;
        let answers = asked.into_iter().map(|(work, at)| work.answered(read.texts[at].clone()));
        Ok((answers.collect(), read.failed))
    }
}

/// Adds what isn't wanted yet, and says where each answer will stand.
fn ask_for<'r>(recorded: &'r [RecordedWork], wanted: &mut Vec<WantedText>) -> Vec<(&'r RecordedWork, usize)> {
    let of_rows = wanted.len();
    let mut asked = Vec::new();
    for work in recorded {
        let Some(text) = work.wanted() else { continue };
        let known = wanted[..of_rows].iter().position(|of_row| of_row.covers(&text));
        asked.push((work, known.unwrap_or(wanted.len())));
        if known.is_none() {
            wanted.push(text);
        }
    }
    asked
}

#[cfg(test)]
pub(crate) mod tests;
