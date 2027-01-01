//! The texts of what the poll had seen, read by the handles it had recorded.
//!
//! A session runs its next statement while somebody looks at it. The handle still stands for the one that the poll saw.
use super::super::{ActivityFrame, ActivityReader, ActivityRecord, RequestLocator, RowTexts, SqlServerSession};
use crate::request_work::{asked_texts::AskedTexts, mssql_module, mssql_request_code};
use crate::statement_texts::{
    StatementText, StatementTexts, WantedText, participant_texts, statement_texts, texts_by_handle,
};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, ErrorCode, NativeIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_protocol::activity::{
    ChainAnswer, ChainMember, CodeContent, CodeIdentity, CodePhase, MissingReason, RequestCode, RequestWork,
};
use std::collections::{BTreeMap, BTreeSet};

/// Enough for 4,096 characters of a statement. An incident shows no more.
pub(in crate::activity::reads::held) const LARGEST_TEXT: u32 = 8 * 1024;

/// What the poll had recorded of one session of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedWork {
    asked: ChainMember,
    work: Work,
    known: bool,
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
        Some(Self { asked: asked.clone(), work, known: false })
    }

    /// A retained answer may save a lookup. It never proves who waited for whom.
    pub(crate) fn in_chain(asked: &ChainMember, chain: &culprit_protocol::activity::AskedChain) -> Option<Self> {
        let known = chain.already_has_text(asked);
        Some(Self { known, ..Self::of(asked)? })
    }

    pub(crate) fn can_read_client_text(&self) -> bool {
        !self.known && self.wanted().is_some_and(|text| text.can_read_client_text())
    }

    fn already_known(&self, row: &ActivityRecord) -> bool {
        if !self.known || self.asked.key != row.facts.key {
            return false;
        }
        let current = ChainMember::of(&row.facts);
        current.query_hash == self.asked.query_hash && current.work_name() == self.asked.work_name()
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

    pub(in crate::activity::reads::held) fn belongs_to(&self, database: u32) -> bool {
        RequestLocator::belongs_to(self.recorded(), database)
    }

    /// The row of the same request shows the text already, and it still ran the same.
    fn is_shown_by(&self, row: &ActivityRecord) -> bool {
        let named = self.recorded();
        named != RequestWork::Unnamed
            && row.facts.key == self.asked.key
            && row.facts.work() == named
            && row.facts.query_hash == self.asked.query_hash
            && row.current_sql.text().is_some()
    }

    fn wanted(&self) -> Option<WantedText> {
        match &self.work {
            Work::Statement(statement) => WantedText::statement(statement, LARGEST_TEXT),
            // The text of a whole procedure says little about the one statement that waited.
            Work::Code(code) if self.is_module() => WantedText::name(code),
            Work::Code(code) => WantedText::batch(code, LARGEST_TEXT),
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
            Ok(text) => match &self.work {
                Work::Statement(_) => DefinitionPayload::sql_with_grammar(&text, &culprit_mssql_portable::GRAMMAR),
                Work::Code(_) | Work::LastBatch { .. } => culprit_mssql_portable::refused_batch::batch_payload(&text),
            },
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
    let named = database.and_then(|database| mssql_request_code(identity.for_the_server()?, database));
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
        let targets = self.chain_texts(frame, shown, recorded)?;
        let read = participant_texts(&mut self.io, &targets.rows.wanted).await?;
        let (answers, failed) = targets.attach(frame, read);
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
        let targets = self.chain_texts(frame, shown, ran.unwrap_or_default())?;
        let read = statement_texts(&mut self.io, &targets.rows.wanted).await?;
        let (answers, failed) = targets.attach(frame, read);
        // The rest of the question and the last look at the server need the same session.
        if failed == Some(MissingReason::NotInTime) && !self.still_holds(connection) {
            return Err(CollectionStop::TimedOut.error());
        }
        let answers = answers.into_iter().map(|(_, answer)| answer).collect();
        Ok(ran.map(|_| AskedTexts::new(answers, failed)))
    }

    fn chain_texts<'r>(
        &self,
        frame: &ActivityFrame,
        shown: &BTreeSet<ActivityKey>,
        recorded: &'r [RecordedWork],
    ) -> Result<ChainTexts<'r>> {
        let conflicts = conflicting_versions(recorded, &frame.records);
        let mut wanted = shown.clone();
        let mut withheld = Vec::new();
        for (index, row) in frame.records.iter().enumerate() {
            let key = &row.facts.key;
            if !wanted.contains(key) {
                continue;
            }
            if recorded.iter().any(|work| work.already_known(row)) {
                wanted.remove(key);
            } else if row.facts.statement_identity.as_ref().is_some_and(|name| conflicts.contains(name)) {
                wanted.remove(key);
                withheld.push(index);
            }
        }
        let mut rows = self.wanted_texts(frame, &wanted, false, self.options.budget.max_sql_bytes)?;
        let asked = ask_for(recorded, &mut rows.wanted, &conflicts);
        Ok(ChainTexts { rows, asked, withheld })
    }

    /// Read volatile client text only. No schema lock, catalog names or plan cache lookup belongs to this question.
    pub(in crate::activity::reads::held) async fn read_client_texts(
        &mut self,
        recorded: &[RecordedWork],
    ) -> Result<AskedTexts> {
        let mut wanted = Vec::new();
        let asked = ask_for(recorded, &mut wanted, &conflicting_versions(recorded, &[]));
        let budget = &self.options.budget;
        if wanted.len() > budget.page_rows.min(budget.max_snapshot_rows) as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        let limit = self.text_byte_limit(wanted.len());
        for text in &mut wanted {
            text.limit_bytes(limit);
        }
        let read = crate::statement_texts::client_texts(&mut self.io, &wanted).await?;
        // There is no settled frame yet. A spent budget cannot pay for the final source proof.
        match read.failed {
            Some(MissingReason::NotInTime) => return Err(CollectionStop::TimedOut.error()),
            Some(MissingReason::LimitReached) => return Err(CollectionStop::QueryLimit.error()),
            _ => {}
        }
        let (answers, failed) = answers_for(asked, read);
        Ok(AskedTexts::new(answers, failed))
    }

    /// The same for a question that has no rows of its own. It is the last thing that the question asks, so whatever goes
    /// wrong with it costs only the texts.
    pub(in crate::activity::reads::held) async fn read_recorded_texts(
        &mut self,
        recorded: &[RecordedWork],
    ) -> Result<(Vec<ChainAnswer>, Option<MissingReason>)> {
        let mut wanted = Vec::new();
        let asked = ask_for(recorded, &mut wanted, &conflicting_versions(recorded, &[]));
        let read = texts_by_handle(&mut self.io, &wanted).await?;
        Ok(answers_for(asked, read))
    }
}

/// A handle and offsets can outlive a procedure version. SQL Server returns only one text for that
/// location. Include saved answers and current rows in the comparison even when no lookup is due for them.
fn conflicting_versions<'a>(recorded: &'a [RecordedWork], rows: &'a [ActivityRecord]) -> BTreeSet<&'a NativeIdentity> {
    let before = recorded.iter().map(|work| (work.recorded(), work.asked.query_hash.as_deref()));
    let now = rows.iter().map(|row| (row.facts.work(), row.facts.query_hash.as_deref()));
    let mut versions = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    for (work, hash) in before.chain(now) {
        let RequestWork::Statement(name) = work else { continue };
        let previous = versions.insert(name, hash);
        if previous.is_some_and(|earlier| earlier != hash) {
            conflicts.insert(name);
        }
    }
    conflicts
}

struct ChainTexts<'r> {
    rows: RowTexts,
    withheld: Vec<usize>,
    asked: Vec<Lookup<'r>>,
}

impl<'r> ChainTexts<'r> {
    fn attach(
        self,
        frame: &mut ActivityFrame,
        mut read: StatementTexts,
    ) -> (Vec<(&'r RecordedWork, ChainAnswer)>, Option<MissingReason>) {
        for index in self.withheld {
            frame.records[index].take_text(ambiguous_text(&mut read));
        }
        let answers = self.asked.into_iter().map(|lookup| (lookup.work, lookup.answer(&mut read))).collect();
        (answers, self.rows.attach(frame, read))
    }
}

/// The source cannot select a version by query hash. Keep any more specific read failure.
fn ambiguous_text(read: &mut StatementTexts) -> StatementText {
    read.failed.get_or_insert(MissingReason::Refused { code: ErrorCode::Unsupported });
    StatementText::missing(PayloadUnavailable::SourceUnavailable)
}

/// An absent position means the location names conflicting versions. Keep the question's identity
/// and its missing text so a separate answer can still establish who held the lock.
struct Lookup<'r> {
    work: &'r RecordedWork,
    position: Option<usize>,
}

impl Lookup<'_> {
    fn answer(&self, read: &mut StatementTexts) -> ChainAnswer {
        let text = match self.position {
            Some(at) => read.texts[at].clone(),
            None => ambiguous_text(read),
        };
        self.work.answered(text)
    }
}

fn answers_for(asked: Vec<Lookup<'_>>, mut read: StatementTexts) -> (Vec<ChainAnswer>, Option<MissingReason>) {
    let answers = asked.into_iter().map(|lookup| lookup.answer(&mut read)).collect();
    (answers, read.failed)
}

/// Adds what isn't wanted yet, and says where each answer will stand.
fn ask_for<'r>(
    recorded: &'r [RecordedWork],
    wanted: &mut Vec<WantedText>,
    conflicts: &BTreeSet<&NativeIdentity>,
) -> Vec<Lookup<'r>> {
    let of_rows = wanted.len();
    let mut asked = Vec::new();
    for work in recorded.iter().filter(|work| !work.known) {
        if matches!(work.recorded(), RequestWork::Statement(name) if conflicts.contains(name)) {
            asked.push(Lookup { work, position: None });
            continue;
        }
        let Some(text) = work.wanted() else { continue };
        let known = wanted[..of_rows].iter().position(|of_row| of_row.covers(&text));
        asked.push(Lookup { work, position: Some(known.unwrap_or(wanted.len())) });
        if known.is_none() {
            wanted.push(text);
        }
    }
    asked
}

#[cfg(test)]
pub(crate) mod tests;
