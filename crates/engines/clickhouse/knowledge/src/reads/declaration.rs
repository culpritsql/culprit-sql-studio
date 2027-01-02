//! What a statement over ClickHouse's system tables says about itself and about the rows that it saves. Nothing here has a
//! default, so a read that forgets something doesn't compile.
//!
//! No read says whether a standby answers it. ClickHouse has none: every replica answers from its own system tables, also
//! while it takes no writes.
use crate::{
    ClickhouseCheck,
    evidence::{CapturedFact, ClickHouseInvestigation, ClickHouseObservation, SCAN_OBSERVATION_SOURCE, readable_id},
};
use culprit_model::{
    Capability, Error, MeasurementScope, NativeIdentity, Result, Source,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    error::{DatabaseCode, DeclaredRight, ErrorDiagnostic},
    hide_secrets,
    i18n::CatalogKey,
    message,
    redact::HiddenValues,
};
use culprit_protocol::{
    CollectionStop, SourceShutdown,
    declared_reads::{AnyRow, CheckedRows, ReadRow, Texts},
    redact::FactShareDisposition,
    saved_scan::RowUse,
};
use serde::de::DeserializeOwned;
use std::any::Any;

use super::{
    CapturedRows, Identity, Parameters, Reach, RecipeKind, Session, Window, decode_response, execution::ExecutionRow,
    health::FailureKinds, invalid_response, logged::whole_texts, profile_events, reach::Effort, validation,
};

/// Whether a collector may send a read. Every release gets the same statements, so an approval is for all of them.
pub type Approval = culprit_protocol::declared_reads::Approval<EveryRelease>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EveryRelease;

/// `measured_cost/` has the numbers of its statement, and it took no longer there than it may.
pub const MEASURED: Approval = Approval::Measured(EveryRelease);

/// A read whose rows a capture saves.
pub trait SystemRead: 'static {
    const RECIPE: Recipe;
    type Sent: SentRow;
    /// What the checks do with its rows. If none reads them yet, it says which one has to.
    const READ_BY: ReadBy;
    /// Two rows as a server sends them, or the only one that there can be. The tests read them. Each text of a customer has
    /// [`CUSTOMER_VALUE`](culprit_protocol::declared_reads::test_support::CUSTOMER_VALUE) in it.
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str;
    /// A part of what only this read makes of its example.
    #[cfg(test)]
    fn saves() -> serde_json::Value;
}

/// When the server with the rows of every [`SystemRead::EXAMPLE`] is asked.
#[cfg(any(test, feature = "native-test-support"))]
pub const EXAMPLE_TIME: &str = "2026-01-02T03:04:00.000000Z";

/// A read for a scan or for a screen. Its rows become a part of the scan, and no capture has them as they are.
pub trait ScanRead: 'static {
    const RECIPE: Statement;
    type Sent: DeserializeOwned;
}

/// What a login asks, and how much of an answer it takes.
pub struct Statement {
    /// Its rows and its coverage have this name, and so do saved reports.
    pub source: &'static str,
    /// What it reads, for the notes of a scan. `None` if the name of the source already says that.
    pub words: Option<CatalogKey<'static>>,
    pub delivers: &'static [Capability],
    /// What a login needs, with every system table that the statement asks.
    pub right: &'static str,
    /// A capture sends the last one. Only a scan sends those before it.
    pub sql: &'static [&'static str],
    /// A longer list is cut, and its coverage says so.
    pub max_rows: u32,
    pub reach: Reach,
}

pub struct Recipe {
    pub statement: Statement,
    /// Goes up when the statement or the meaning of a row changes.
    pub version: u32,
    /// The captures that send it. How often one comes belongs to its [`RecipeKind`].
    pub asked_for: &'static [RecipeKind],
    pub servers: Servers,
    /// Without one the read is declared, and no capture sends it.
    pub approval: Approval,
    pub turn: Turn,
    pub asks: fn(&Asked<'_>) -> Question,
    /// The values that only this statement has. Those of [`SavedRead::parameters`] come by themselves.
    pub binds: fn(&Asked<'_>, &Window) -> Result<Parameters>,
}

/// Which servers have such rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Servers {
    Every,
    /// One without them refuses the statement with this code. Then the answer is empty, and its coverage says so.
    OthersRefuse(DatabaseCode),
}

impl Servers {
    fn lack_the_rows(self, error: &Error) -> bool {
        let Self::OthersRefuse(code) = self else { return false };
        error.diagnostic().and_then(ErrorDiagnostic::native_code) == Some(code)
    }
}

/// What becomes of a read if its capture may not send as many statements, or keep as many rows, as its reads want.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// The capture keeps a statement for it, whatever else it has to leave out.
    Kept,
    InOrder,
    /// It explains what the others have found. So it comes after them, and gets the statements and rows that they leave.
    Last,
}

/// What a capture knows when it asks a read.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    pub owner: &'a Identity,
    /// It ends when the capture began.
    pub window: &'a Window,
    /// The application's names for its endpoints that the connection may show.
    pub endpoint_labels: &'a str,
    pub max_plan_bytes: u32,
    /// The one execution that the capture is about.
    pub recorded: Option<Recorded<'a>>,
    /// What the capture already has. A read with [`Turn::Last`] gets everything that the others have found.
    pub records: &'a [CapturedFact],
}

impl<'a> Asked<'a> {
    /// About the database or its node, and not about one execution.
    pub fn about(owner: &'a Identity, window: &'a Window, endpoint_labels: &'a str) -> Self {
        Self { owner, window, endpoint_labels, max_plan_bytes: 0, recorded: None, records: &[] }
    }

    pub(super) fn found(&self) -> impl Iterator<Item = &'a ClickHouseObservation> + use<'a> {
        self.records.iter().filter_map(CapturedFact::observation)
    }
}

#[derive(Clone, Copy)]
pub struct Recorded<'a> {
    pub focus: &'a ClickHouseInvestigation,
    /// What the log says about it. `None` until that read has answered.
    pub execution: Option<&'a ExecutionRow>,
}

/// What a read has to do with this capture.
pub enum Question {
    /// It asks about this time. If that isn't all of the time that matters, the answer is never complete.
    About { time: Window, is_all: bool },
    /// It belongs to the capture, but the server can't answer it yet.
    Skipped(CollectionStop),
    /// The capture is about something else.
    NotAsked,
}

impl Question {
    pub fn about(time: Window) -> Self {
        Self::About { time, is_all: true }
    }
}

/// It asks about all of the time that the capture is about.
pub fn whole_time(asked: &Asked<'_>) -> Question {
    Question::about(asked.window.clone())
}

pub fn nothing_else(_: &Asked<'_>, _: &Window) -> Result<Parameters> {
    Ok(vec![])
}

#[derive(Clone, Copy, Debug)]
pub enum ReadBy {
    /// A check sees them together with the rows of other reads, or none needs them.
    Rows(RowUse),
    /// These checks look at each row as it is. Their findings name the subject of the row, and so they lead to it.
    TheRowItself(&'static [&'static str], CheckedRows),
}

impl ReadBy {
    const fn rows(self) -> RowUse {
        match self {
            Self::Rows(rows) => rows,
            Self::TheRowItself(checks, _) => RowUse::Judged(checks),
        }
    }

    /// The rows, if a check looks at them as they are. Then a scan has to ask the read of its `recipe`.
    const fn checked(self, recipe: &Recipe) -> Option<CheckedRows> {
        let Self::TheRowItself(_, rows) = self else { return None };
        rows.assert_fits(&[recipe.statement.source]);
        let (mut of_the_database, mut at) = (false, 0);
        while at < recipe.asked_for.len() {
            of_the_database |= matches!(recipe.asked_for[at], RecipeKind::Operational);
            at += 1;
        }
        assert!(
            of_the_database && !matches!(recipe.turn, Turn::Last),
            "no scan asks this read, so its check would wait for rows that never come"
        );
        Some(rows)
    }
}

/// An incident starts from these rows, or they stand beside one.
pub const HEALTH: ReadBy = ReadBy::Rows(RowUse::Judged(&[ClickhouseCheck::ClickhouseHealth.name()]));
/// They explain one execution that has an incident already.
pub const EXPLAINS_AN_INCIDENT: ReadBy = ReadBy::Rows(RowUse::EvidenceOnly(EvidenceUse::Incidents));

/// A row as the server sends it. Most reads save it like that.
pub trait SentRow: DeserializeOwned {
    type Row: SystemRow;
    fn rows(sent: Vec<Self>, asked: &Asked<'_>, time: &Window) -> Result<Answer<Self::Row>>;
}

pub struct Answer<Row> {
    pub rows: Vec<Row>,
    /// Why these aren't all rows of the server, if the read can tell that from them.
    pub part: Option<WhyPartial>,
    /// Set if the server counted the kinds of all rows, also of those that it didn't send.
    pub kinds: Option<FailureKinds>,
}

impl<Row> Answer<Row> {
    pub fn of(rows: Vec<Row>) -> Self {
        Self { rows, part: None, kinds: None }
    }
}

impl<Row: SystemRow + DeserializeOwned> SentRow for Row {
    type Row = Row;

    fn rows(sent: Vec<Self>, _: &Asked<'_>, _: &Window) -> Result<Answer<Row>> {
        Ok(Answer::of(sent))
    }
}

/// A row that a capture saves. The table makes a [`ReadRow`] from it.
pub trait SystemRow: Sized + 'static {
    const TEXTS: Texts<Self>;
    const TIME: RowTime<Self>;
    /// Its names, IDs and states that a shared report shows letter by letter, even with a password in one. The report shows
    /// every other text without it, or a label instead.
    const SHOWN: &'static [&'static str];
    /// The IDs that clients chose for their requests. The server can send one that no report can show, and then something
    /// stands for it.
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String>;
    /// With the node, and with the database if the row is about one. A report finds the same thing by it in another capture.
    fn identity(&self) -> NativeIdentity;
    /// Its identity is already checked.
    fn is_valid(&self) -> bool;
    /// What a shared report may not show.
    fn hide(&mut self, hidden: &mut HiddenValues);
}

/// When the row was true. So a capture can't have one from another time or about another execution.
pub enum RowTime<Row> {
    /// When the server answered, or at a time in the row that nothing in the capture limits.
    AtTheCapture,
    /// One of the last minutes before the capture. The row has its first second.
    Minute(fn(&Row) -> i64),
    /// The row has the clock of the server in microseconds, and it's within the capture.
    Within(fn(&Row) -> i64),
    /// The capture began then.
    Before(fn(&Row, &str) -> bool),
    /// The same for the capture of a node, which began and ended at these times. If the row names a database, that can be any
    /// one of the node.
    OfTheNode(fn(&Row, &str, &str) -> bool),
    /// It's about the execution that the capture is about. The capture began and ended at these times.
    OfTheExecution(fn(&Row, &ClickHouseInvestigation, &str, &str) -> bool),
}

/// A partition can be a customer's number, and the names of its parts begin with it. So a label stands for the name.
pub fn label(hidden: &mut HiddenValues, what: &'static str, name: &mut String) {
    if !name.is_empty() {
        *name = hidden.label(what, name);
    }
}

/// A row of the table without its type.
pub trait AnySystemRow: AnyRow {
    fn identity(&self) -> NativeIdentity;
    fn fits(&self, description: &validation::Description) -> bool;
}

impl<Row: SystemRow + ReadRow> AnySystemRow for Row {
    fn identity(&self) -> NativeIdentity {
        SystemRow::identity(self)
    }

    fn fits(&self, description: &validation::Description) -> bool {
        validation::fits(self, description)
    }
}

/// All rows describe the server that has the database.
pub const SCOPE: MeasurementScope = MeasurementScope::Server;

pub fn is_valid<Row: SystemRow>(row: &Row) -> bool {
    let identity = row.identity();
    // The system table supplies a single decoded table component. A dot can be part of this name. The database, when
    // present, has its own identity slot.
    let is_table = |name: &String| culprit_model::dialect::is_valid_quoted_identifier_content(name);
    identity.is_valid() && identity.qualifiers.get("table").is_none_or(is_table) && row.is_valid()
}

/// Keep measurements and schema objects. Shared table references must agree with the corresponding database field so a join
/// uses the same owner before and after projection.
pub fn share<Row: SystemRow>(row: &mut dyn Any, hidden: &mut HiddenValues) -> FactShareDisposition {
    let shared = row.downcast_mut::<Row>().ok_or(()).and_then(|row| {
        // A placeholder cannot turn a malformed original into admissible evidence.
        is_valid(row).then_some(()).ok_or(())?;
        hidden.try_share(|hidden| {
            hide_secrets((Row::REQUEST_IDS)(row));
            row.hide(hidden);
            is_valid(row).then_some(()).ok_or(())
        })
    });
    match shared {
        Ok(()) => FactShareDisposition::Keep,
        Err(()) => withheld(),
    }
}

pub fn withheld() -> FactShareDisposition {
    FactShareDisposition::DropAndRecordUnavailable {
        order: 0,
        source: SCAN_OBSERVATION_SOURCE,
        message: message!("collection.invalid_source"),
    }
}

/// A statement of the table, without the type of its rows.
#[derive(Clone, Copy)]
pub struct Read {
    pub source: Source,
    pub statements: &'static [&'static str],
    pub row_limit: u32,
    pub reach: Reach,
}

impl Read {
    /// The statement of a capture.
    pub fn sent(&self) -> &'static str {
        self.statements[self.statements.len() - 1]
    }

    pub(super) const fn of(statement: &Statement, needs: &'static [DeclaredRight]) -> Self {
        let Statement { source, words, delivers, sql, max_rows, reach, .. } = *statement;
        let reads = match words {
            Some(words) => words,
            None => Source::BY_NAME,
        };
        Self { source: Source { name: source, reads, delivers, needs }, statements: sql, row_limit: max_rows, reach }
    }
}

/// The rows of a read, or the limit that kept it from being asked.
pub(super) type Answered = std::result::Result<CapturedRows, CollectionStop>;

type Decoded = fn(&[u8], &Asked<'_>, &Window) -> Result<CapturedRows>;

/// A read of the table that a capture sends, without its type.
#[derive(Clone, Copy)]
pub struct SavedRead {
    pub read: Read,
    pub version: u32,
    pub asked_for: &'static [RecipeKind],
    pub approval: Approval,
    pub turn: Turn,
    pub read_by: RowUse,
    /// The rows, if a check looks at them as they are.
    pub checked: Option<CheckedRows>,
    /// The rows of its [`SystemRead::EXAMPLE`].
    #[cfg(any(test, feature = "native-test-support"))]
    pub example: &'static str,
    pub(super) asks: fn(&Asked<'_>) -> Question,
    binds: fn(&Asked<'_>, &Window) -> Result<Parameters>,
    servers: Servers,
    decode: Decoded,
}

impl SavedRead {
    pub(super) const fn of<R>(read: Read) -> Self
    where
        R: SystemRead,
        <R::Sent as SentRow>::Row: Into<ClickHouseObservation>,
    {
        let Recipe { version, asked_for, servers, approval, turn, asks, binds, .. } = R::RECIPE;
        Self {
            read,
            version,
            asked_for,
            approval,
            turn,
            read_by: R::READ_BY.rows(),
            checked: R::READ_BY.checked(&R::RECIPE),
            #[cfg(any(test, feature = "native-test-support"))]
            example: R::EXAMPLE,
            asks,
            binds,
            servers,
            decode: decoded::<R>,
        }
    }

    /// Exactly the values that the statement names. The read's own ones come before those that many statements have.
    pub fn parameters(&self, asked: &Asked<'_>, time: &Window, rows: u32) -> Result<Parameters> {
        let mut values = (self.binds)(asked, time)?;
        values.extend(time.parameters(rows));
        values.extend([
            ("node", asked.owner.node.clone()),
            ("server", asked.owner.server_uuid.clone()),
            ("endpoint_labels", asked.endpoint_labels.to_owned()),
            profile_events(),
        ]);
        values.extend(whole_texts());
        let mut named = std::collections::BTreeSet::new();
        let sql = self.read.sent();
        values.retain(|(name, _)| sql.contains(&format!("{{{name}:")) && named.insert(*name));
        Ok(values)
    }

    /// Ask for the longest part of this time that the server can go over in one statement. The answer is for the time that
    /// comes with it.
    pub(super) async fn answer(
        &self,
        session: &impl Session,
        asked: &Asked<'_>,
        time: &Window,
        limit: u32,
        effort: &mut Effort,
    ) -> Result<(Vec<u8>, Window)> {
        // The extra row says that there are more. Nobody ever gets it.
        let parameters = |time: &Window| self.parameters(asked, time, limit.min(self.read.row_limit) + 1);
        effort.read(session, &self.read, time, parameters).await
    }

    pub(super) fn rows(&self, answer: &[u8], asked: &Asked<'_>, read: &Window, limit: u32) -> Result<CapturedRows> {
        let mut captured = (self.decode)(answer, asked, read)?;
        captured.keep(limit.min(self.read.row_limit) as usize);
        Ok(captured)
    }

    /// Ask what this question says, for a capture and for a scan. `None` if both are about something else, and a limit where
    /// the server can't answer yet. An answer for a part of the time says that it isn't all.
    pub(super) async fn ask(
        &self,
        session: &impl Session,
        asked: &Asked<'_>,
        question: &Question,
        limit: u32,
        effort: &mut Effort,
    ) -> Result<Option<Answered>> {
        let (time, is_all) = match question {
            Question::About { time, is_all } => (time, *is_all),
            Question::Skipped(stop) => return Ok(Some(Err(*stop))),
            Question::NotAsked => return Ok(None),
        };
        let mut rows = self.capture(session, asked, time, limit, effort).await?;
        if !is_all {
            rows.part.get_or_insert(SourcePart::Because(WhyPartial::OnlyAsked));
        }
        Ok(Some(Ok(rows)))
    }

    pub async fn capture(
        &self,
        session: &impl Session,
        asked: &Asked<'_>,
        time: &Window,
        limit: u32,
        effort: &mut Effort,
    ) -> Result<CapturedRows> {
        let answered = self.answer(session, asked, time, limit, effort).await;
        let lacks_them = answered.as_ref().is_err_and(|error| self.servers.lack_the_rows(error));
        if lacks_them && session.shutdown() == SourceShutdown::Quiescent {
            return Ok(CapturedRows::new(vec![], Some(SourcePart::Because(WhyPartial::LeftOut))));
        }
        let (answer, read) = answered?;
        Ok(CapturedRows { unread_log: read.unread_of(time), ..self.rows(&answer, asked, &read, limit)? })
    }
}

/// Check the whole returned roster, including the lookahead row, before publishing any observations.
fn decoded<R>(answer: &[u8], asked: &Asked<'_>, time: &Window) -> Result<CapturedRows>
where
    R: SystemRead,
    <R::Sent as SentRow>::Row: Into<ClickHouseObservation>,
{
    let of_a_node = matches!(<R::Sent as SentRow>::Row::TIME, RowTime::OfTheNode(_));
    let Answer { mut rows, part, kinds } = R::Sent::rows(decode_response(answer)?, asked, time)?;
    for id in rows.iter_mut().flat_map(<R::Sent as SentRow>::Row::REQUEST_IDS) {
        *id = readable_id(id);
    }
    let is_own = |row: &<R::Sent as SentRow>::Row| {
        let identity = row.identity();
        is_valid(row)
            && identity.qualifiers.get("node") == Some(&asked.owner.node)
            && (of_a_node || identity.qualifiers.get("database").is_none_or(|own| own == &asked.owner.database))
    };
    if !rows.iter().all(is_own) {
        return Err(invalid_response());
    }
    let rows = rows.into_iter().map(Into::into).collect();
    Ok(CapturedRows { kinds, ..CapturedRows::new(rows, part.map(SourcePart::Because)) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::disk_space::DiskSpace;

    /// A read that breaks this doesn't compile, because its table asks it there.
    #[test]
    fn a_scan_asks_each_read_whose_rows_a_check_looks_at() {
        let fits = |asked_for, turn| {
            let recipe = Recipe { asked_for, turn, ..DiskSpace::RECIPE };
            std::panic::catch_unwind(|| DiskSpace::READ_BY.checked(&recipe)).is_ok()
        };
        assert!(fits(&[RecipeKind::NodeHealth, RecipeKind::Operational], Turn::InOrder));
        assert!(!fits(&[RecipeKind::NodeHealth], Turn::InOrder));
        assert!(!fits(&[RecipeKind::Operational], Turn::Last));
    }
}
