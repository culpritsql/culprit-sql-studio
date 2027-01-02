//! What a declaration records for the tests, and how they find it.
use super::{Cost, DeclaredRecipe, PartWithRights, Recipe, Repeats, RowsOfReads};
use crate::{
    capture_recipes::CaptureRead,
    facts::MssqlFact,
    row::{NativeRow, Val, optional_signed_integer},
};
use culprit_protocol::activity::{ActivityLock, RequestPoint, RequestSession};
/// A read without its type, for the tests.
pub struct Tried {
    pub id: &'static str,
    pub cost: Cost,
    pub repeats: Repeats,
    pub parts: &'static [PartWithRights],
    pub recordings: fn() -> Vec<Answers>,
    pub saves: fn() -> serde_json::Value,
}

impl Tried {
    pub(crate) const fn read<R: DeclaredRecipe>() -> Self {
        let Recipe { id, cost, repeats, parts, .. } = R::RECIPE;
        Self { id: id.name(), cost, repeats, parts, recordings: R::recordings, saves: R::saves }
    }

    pub fn of(read: &CaptureRead) -> &'static Self {
        super::TRIED.iter().find(|tried| tried.id == read.id).unwrap()
    }
}

/// The number that the database has in a recording, and in the object that a selected read asks about.
pub const RECORDED_DATABASE: i64 = 7;

/// Stands first among the parts of an answer that only a login without the right gets. A statement needs one if it asks for
/// the right before it reads, or catches the refusal. If each right hides something else, the right is one of the parts.
pub const WITHOUT_RIGHT: &str = "(without the right)";

/// Stands for a request with one row a page, in place of an answer. So a recording needs only a few rows for the statement
/// that goes on after a page.
pub const ONE_ROW_A_PAGE: &str = "(one row a page)";

/// The answers of one server: the first one whose parts are all in a statement or in its texts is what that statement gets.
/// If the server says something else later, the later answer has the same parts and comes after it.
pub type Answers = Vec<(&'static [&'static str], Vec<NativeRow>)>;

const VERSION: &[&str] = &["the version of SQL Server"];

/// Begins a recording that only SQL Server with this major version gives: 14, 16 or 17. The other recordings belong to every
/// admitted server, and there the version is 16.
pub fn on_version(major: i64) -> (&'static [&'static str], Vec<NativeRow>) {
    (VERSION, vec![NativeRow::of(&[("major", Val::Int(major))])])
}

pub fn recorded_version(answers: &Answers) -> Option<i64> {
    match answers.first()? {
        (parts, rows) if *parts == VERSION => optional_signed_integer(&rows[0], "major").unwrap(),
        _ => None,
    }
}

const REFUSAL: &str = "the login may not read this";

/// The answer to a statement that the server refuses. The read then goes on with another one.
pub fn refused() -> Vec<NativeRow> {
    vec![NativeRow::of(&[(REFUSAL, Val::Null)])]
}

pub fn is_refusal(rows: &[NativeRow]) -> bool {
    rows.iter().any(|row| row.get(REFUSAL).is_some())
}

const FAILURE: &str = "the statement ends with this error";

/// The answer to a statement that fails on this server, whoever asks.
pub fn failing_with(number: u32) -> Vec<NativeRow> {
    vec![NativeRow::of(&[(FAILURE, Val::Int(number.into()))])]
}

pub fn failure(rows: &[NativeRow]) -> Option<u32> {
    rows.iter().find_map(|row| match row.get(FAILURE)? {
        Val::Int(number) => u32::try_from(*number).ok(),
        _ => None,
    })
}

impl<Session: RequestSession, Lock: ActivityLock, Source, Row> MssqlFact<RequestPoint<Session, Lock>, Source, Row> {
    /// Whether a read of the table alone has such rows, so that they say themselves how they are told apart.
    pub fn is_of_a_read(&self) -> bool {
        self.read_row().is_some()
    }

    /// Where the row says that it has a customer's text, also if this one has none there.
    pub fn masked_places(&self) -> Vec<&'static str> {
        self.read_row().map(|row| row.places()).unwrap_or_default()
    }

    /// Those of them that repeat the request of the question, which no poll reads a text for.
    pub fn asked_places(&self) -> &'static [&'static str] {
        self.read_row().map(|row| row.asked_places()).unwrap_or_default()
    }
}
