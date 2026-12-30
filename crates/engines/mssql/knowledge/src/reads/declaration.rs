//! What a read has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
use super::DeclaredRead;
use crate::capture_recipes::{CaptureLimit, Selects, Uses};
use crate::dataset::{DatabaseAnalysis, MssqlDataset};
use crate::facts::MssqlFact;
use crate::rights;
use crate::row::NativeRow;
use crate::safety::DeclaredSql;
use crate::subject::Identity;
use culprit_model::{GrammarProfile, MeasurementScope, Result, error::DeclaredRight, plan::DefinitionPayload};
use culprit_protocol::{
    DatasetFields, DefinitionContentKind, DefinitionFields, RecipePurpose, recipes::RecipeSubject,
    redact::FactShareDisposition, saved_scan::ScanUse,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{any::Any, marker::PhantomData};

/// One read of SQL Server, whatever its form.
pub trait DeclaredRecipe: Sized + Send + Sync + 'static {
    const RECIPE: Recipe<Self>;
    /// What a server answered. More than one if the server's version or rights change the statements. The tests run the
    /// read against each of them, so a read without one doesn't compile there.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers>;
}

/// A read that fills one dataset with one kind of row.
pub trait DatasetRead: DeclaredRecipe {
    type Row: ReadRow + Serialize + DeserializeOwned + Clone + Send + Sync;
    const SAVED: Saved;
    /// What the checks do with its rows. If none reads them yet, it says which one has to. Those of a dataset that every
    /// engine has are read the same way for all of them, which is [`ScanUse::Shared`].
    const READ_BY: ScanUse<DatabaseAnalysis>;
}

/// The place of a read in the table. Only its row there can write this.
pub trait Listed: DatasetRead {
    const NAME: DeclaredRead;
    const DATASET: DatasetFields<MssqlDataset>;
    fn into_fact<Request, Source, Row>(row: Self::Row) -> MssqlFact<Request, Source, Row>;
}

/// The name of a read in schedules, logs and incidents. It knows its read, so one recipe can't take what it doesn't say
/// from another one.
pub struct ReadId<Read> {
    name: &'static str,
    read: PhantomData<fn() -> Read>,
}

impl<Read> ReadId<Read> {
    pub const fn new(name: &'static str) -> Self {
        Self { name, read: PhantomData }
    }

    pub const fn name(&self) -> &'static str {
        self.name
    }
}

/// What a read asks, what it may spend and who may ask it.
pub struct Recipe<Read> {
    pub id: ReadId<Read>,
    /// Goes up when the statements or the meaning of a row change.
    pub version: u32,
    pub purpose: RecipePurpose,
    pub subjects: &'static [RecipeSubject],
    /// An empty list means every edition.
    pub editions: &'static [i64],
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    pub without_rights: WithoutRights,
    /// What only a part of the answer needs. Without it that part is missing, and everything else in the answer stays.
    pub parts: &'static [PartWithRights],
    pub limit: CaptureLimit,
    pub cost: Cost,
    pub repeats: Repeats,
    /// Whether it comes with a built-in profile that admits its statements. Without one its cost is unqualified.
    pub builtin_safety: bool,
    /// Whether a cost that was measured on a server can admit it, which only a baseline has.
    pub measured_profile: bool,
    /// Every statement that it can send.
    pub sql: DeclaredSql,
}

impl<Read> Recipe<Read> {
    pub(super) const fn is_sound(&self, selects: Selects) {
        assert!(
            matches!(self.purpose, RecipePurpose::Baseline) != matches!(self.repeats, Repeats::WhenAsked),
            "a baseline says how often it repeats, and every other read only answers a question"
        );
        assert!(
            match self.repeats {
                Repeats::EverySeconds(_) => matches!(selects, Selects::Dataset(DatasetFields::Native(_))),
                Repeats::AsForEveryEngine => !matches!(selects, Selects::Dataset(DatasetFields::Native(_))),
                Repeats::WhenAsked => true,
            },
            "a read says itself how often it repeats if only SQL Server has its dataset"
        );
        assert!(
            matches!(self.without_rights, WithoutRights::ObjectsHidden) == name(self.rights, rights::EVERY_OBJECT),
            "a read of objects declares the right to see them, and only such a read says that they can be hidden"
        );
        let mut at = 0;
        while at < self.parts.len() {
            let PartWithRights { rights, lacks, .. } = &self.parts[at];
            assert!(!rights.is_empty() && !lacks.is_empty(), "a part says which right shows it, and what it is");
            assert!(
                !(name(rights, rights::EVERY_OBJECT) && name(self.rights, rights::EVERY_OBJECT)),
                "without a right that the whole read needs, more than a part is missing"
            );
            at += 1;
        }
    }
}

/// Whether `wanted` is one of the rights, or a part of one.
const fn name(rights: &[DeclaredRight], wanted: &str) -> bool {
    let mut at = 0;
    while at < rights.len() {
        let (right, part) = (rights[at].right.as_bytes(), wanted.as_bytes());
        let mut start = 0;
        while start + part.len() <= right.len() {
            let mut same = 0;
            while same < part.len() && right[start + same] == part[same] {
                same += 1;
            }
            if same == part.len() {
                return true;
            }
            start += 1;
        }
        at += 1;
    }
    false
}

/// What a saved capture says about the read that took it.
pub struct Saved {
    /// Its coverage has this name, and a row counts only under it. Saved reports hold it.
    pub source: &'static str,
    /// What the capture calls the read.
    pub capture: &'static str,
    pub process: Process,
}

/// What a read uses of its server at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cost {
    /// `measured_cost.json` holds the numbers for these statements, and none of them is higher.
    Measured(Uses),
    /// It counts as using everything, so every limit stops it. With the reason why nobody measured it.
    Unmeasured(&'static str),
    /// Nobody measured it either, but its SQL shows that it writes no log. So only the limit of the log lets it through. Only
    /// for a read that can't be measured, because no server that answers it can be set up for that. With that reason.
    UnmeasuredButWritesNoLog(&'static str),
}

/// What a login gets that lacks a right of the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithoutRights {
    /// The server refuses the statement, and the source is a gap that names the right.
    Refused,
    /// The server leaves out the objects whose definition the login can't see, and says nothing. So the read asks for that
    /// right before and after its statements, and without it the source is a gap that names it.
    ObjectsHidden,
}

/// A part of an answer that needs more rights than the rest. The server doesn't refuse the read without them, so nobody
/// would notice. The answer itself has to name the right. Several parts can need the same one, and are missing together.
#[derive(Clone, Copy, Debug)]
pub struct PartWithRights {
    /// They aren't among the rights of the read, because a refusal would name them for nothing.
    pub rights: &'static [DeclaredRight],
    /// What the server leaves out and doesn't say. Empty if the statement asks for the right, and the server says no.
    pub hides: &'static [Hidden],
    /// What the answer then lacks. Each of them has to be in a recording.
    pub lacks: &'static [Lacking],
}

/// What a server doesn't show to a login without a right.
#[derive(Clone, Copy, Debug)]
pub enum Hidden {
    /// The column with this name is empty.
    Column(&'static str),
    /// These rows aren't there. It's asked about the rows of every statement that belongs to the read alone.
    Rows(fn(&NativeRow) -> bool),
    /// The server refuses each statement that reads this view, and the read goes on without it.
    View(&'static str),
    /// The statement itself goes on after the refusal, and this column has the number of the error.
    Refusal(&'static str),
    /// The proof of the owner doesn't say when the server started, and the read goes on.
    ServerStart,
}

/// What an answer lacks if one of its parts is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lacking {
    /// The field of a saved row with this name, wherever the row has one. The row or the coverage of its source names the
    /// right.
    Field(&'static str),
    /// Rows of this source. Its coverage is a gap that names the right.
    RowsOf(&'static str),
    /// Which run of the server the rows of this source are from. All of them are there, and its coverage names the right.
    ServerOf(&'static str),
}

/// How long a capture stands for the present state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeats {
    /// A new connection reads it by itself, and again after this time.
    EverySeconds(u32),
    /// The same, but the dataset isn't SQL Server's own, so a collector reads it equally often on every engine.
    AsForEveryEngine,
    /// Only for the question that asked for it.
    WhenAsked,
}

impl Repeats {
    pub(crate) const fn seconds(self) -> Option<u32> {
        match self {
            Self::EverySeconds(seconds) => Some(seconds),
            Self::AsForEveryEngine | Self::WhenAsked => None,
        }
    }
}

/// Whether a saved row counts without the process of the server that it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Process {
    /// The rows are in the memory of one process, and each start and each replica has others.
    Required,
    /// The capture names the process if the server says it, which Azure SQL Database doesn't.
    IfKnown,
}

/// One row of a capture. A row that holds a request is one for every request type of a host.
pub trait ReadRow: Sized + 'static {
    const TEXTS: Texts<Self>;
    const SHARED: Shared;
    /// What one row is about, the server or the database.
    const SCOPE: MeasurementScope;
    /// Tells the row from the others of its capture, and finds the same one in the next capture.
    fn key(&self) -> Result<String>;
    fn is_valid(&self) -> bool;
}

/// The customer's own texts in a row. Everybody sees names, IDs, states, clocks and counts.
pub enum Texts<Row: 'static> {
    None,
    Masked(&'static [MaskedText<Row>]),
    /// The row has a request, a list or a plan with texts, so each row has them at other places.
    Nested(NestedTexts<Row>),
}

#[cfg(any(test, feature = "native-test-support"))]
impl<Row> Texts<Row> {
    /// Every place that a saved row can have one at, also those that only repeat the question.
    pub(super) fn places(&self) -> Vec<&'static str> {
        match self {
            Self::None => Vec::new(),
            Self::Masked(texts) => texts.iter().map(|text| text.at).collect(),
            Self::Nested(texts) => [texts.at, texts.asked].concat(),
        }
    }
}

/// The archive keeps the text by itself, and the row keeps its place. Both are declared with how it's masked.
pub struct MaskedText<Row> {
    pub kind: DefinitionContentKind,
    /// Where it is in the saved row.
    pub at: &'static str,
    /// `None` if this row has none.
    pub text: fn(&Row) -> Option<&DefinitionPayload>,
    pub mask: fn(&mut Row, &GrammarProfile),
}

pub struct NestedTexts<Row> {
    /// Every place that a saved row can have one at. A `*` is a position in a list, and `**` is wherever a request keeps the
    /// text of its statement or batch.
    pub at: &'static [&'static str],
    /// Those that the read itself leaves empty. The row repeats the request of the question as the poll saw it, and a poll
    /// reads no text. Or another read has the text.
    pub asked: &'static [&'static str],
    pub record: for<'a> fn(&'a Row, &mut DefinitionFields<'a, '_>),
    pub mask: fn(&mut Row, &GrammarProfile),
}

/// Who sees the rows outside the archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shared {
    /// Nobody. A report that is given away has what a check or a section made of them.
    Never,
}

/// What a point read is about. Its owner proved itself, and the server has room for the read.
pub struct Asked<'a> {
    pub(super) budget: &'a culprit_protocol::CollectionBudget,
    pub(super) limit: usize,
    pub(super) owner: &'a Identity,
}

#[cfg(test)]
impl<'a> Asked<'a> {
    pub(crate) fn about(owner: &'a Identity, budget: &'a culprit_protocol::CollectionBudget, limit: usize) -> Self {
        Self { budget, limit, owner }
    }
}

impl Asked<'_> {
    pub fn budget(&self) -> &culprit_protocol::CollectionBudget {
        self.budget
    }

    /// How many rows it may have. One more makes the read fail, because a list that was cut short proves no absence.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The number that every row of the database has. Azure SQL Database shows a login only its own database, so there is
    /// nothing to compare, and a server has more than one.
    pub fn database_id(&self) -> Option<u32> {
        match self.owner {
            Identity::CatalogDatabase(database) => Some(database.database_id()),
            Identity::LocalDatabase(database) => Some(database.database_id),
            _ => None,
        }
    }

    pub fn is_a_pool(&self) -> bool {
        matches!(self.owner, Identity::PoolServed(_))
    }
}

/// A declared row without its type, for the places that hold one of any read.
pub(crate) trait AnyRow {
    fn row_key(&self) -> Result<String>;
    fn is_valid_row(&self) -> bool;
    fn scope(&self) -> MeasurementScope;
    fn disposition(&self) -> FactShareDisposition;
    fn record_texts<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>);
    fn mask_texts(&mut self, grammar: &GrammarProfile);
    fn as_any(&self) -> &dyn Any;
    #[cfg(any(test, feature = "native-test-support"))]
    fn places(&self) -> Vec<&'static str>;
    /// Those of them that only repeat the question.
    #[cfg(any(test, feature = "native-test-support"))]
    fn asked_places(&self) -> &'static [&'static str];
}

impl<Row: ReadRow> AnyRow for Row {
    fn row_key(&self) -> Result<String> {
        ReadRow::key(self)
    }

    fn is_valid_row(&self) -> bool {
        ReadRow::is_valid(self)
    }

    fn scope(&self) -> MeasurementScope {
        Row::SCOPE
    }

    fn disposition(&self) -> FactShareDisposition {
        match Row::SHARED {
            Shared::Never => FactShareDisposition::OutsideSnapshot,
        }
    }

    fn record_texts<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        match Row::TEXTS {
            Texts::None => {}
            Texts::Masked(texts) => {
                for MaskedText { kind, at, text, .. } in texts {
                    if let Some(text) = text(self) {
                        fields.add(*kind, at, text);
                    }
                }
            }
            Texts::Nested(texts) => (texts.record)(self, fields),
        }
    }

    fn mask_texts(&mut self, grammar: &GrammarProfile) {
        match Row::TEXTS {
            Texts::None => {}
            Texts::Masked(texts) => texts.iter().for_each(|text| (text.mask)(self, grammar)),
            Texts::Nested(texts) => (texts.mask)(self, grammar),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn places(&self) -> Vec<&'static str> {
        Row::TEXTS.places()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn asked_places(&self) -> &'static [&'static str] {
        match Row::TEXTS {
            Texts::None | Texts::Masked(_) => &[],
            Texts::Nested(texts) => texts.asked,
        }
    }
}

/// A read without its type, for the tests.
#[cfg(any(test, feature = "native-test-support"))]
pub struct Tried {
    pub id: &'static str,
    pub cost: Cost,
    pub repeats: Repeats,
    pub parts: &'static [PartWithRights],
    pub recordings: fn() -> Vec<Answers>,
}

#[cfg(any(test, feature = "native-test-support"))]
impl Tried {
    pub(super) const fn read<R: DeclaredRecipe>() -> Self {
        let Recipe { id, cost, repeats, parts, .. } = R::RECIPE;
        Self { id: id.name(), cost, repeats, parts, recordings: R::recordings }
    }

    /// `None` if the read isn't in the table yet.
    pub fn of(id: &str) -> Option<&'static Self> {
        super::TRIED.iter().find(|read| read.id == id)
    }
}

/// Every text of a customer in a recording has this value in it. The tests look for it where it must no longer be.
#[cfg(any(test, feature = "native-test-support"))]
pub const CUSTOMER_VALUE: &str = "value of a customer";

/// The number that the database has in a recording, and in the object that a selected read asks about.
#[cfg(any(test, feature = "native-test-support"))]
pub const RECORDED_DATABASE: i64 = 7;

/// Stands first among the parts of an answer that only a login without the right gets. A statement needs one if it asks for
/// the right before it reads, or catches the refusal. If each right hides something else, the right is one of the parts.
#[cfg(any(test, feature = "native-test-support"))]
pub const WITHOUT_RIGHT: &str = "(without the right)";

/// Stands for a request with one row a page, in place of an answer. So a recording needs only a few rows for the statement
/// that goes on after a page.
#[cfg(any(test, feature = "native-test-support"))]
pub const ONE_ROW_A_PAGE: &str = "(one row a page)";

/// The answers of one server: the first one whose parts are all in a statement or in its texts is what that statement gets.
/// If the server says something else later, the later answer has the same parts and comes after it.
#[cfg(any(test, feature = "native-test-support"))]
pub type Answers = Vec<(&'static [&'static str], Vec<NativeRow>)>;

#[cfg(any(test, feature = "native-test-support"))]
const VERSION: &[&str] = &["the version of SQL Server"];

/// Begins a recording that only SQL Server with this major version gives: 11, 16 or 17. The other recordings belong to every
/// admitted server, and there the version is 16.
#[cfg(any(test, feature = "native-test-support"))]
pub fn on_version(major: i64) -> (&'static [&'static str], Vec<NativeRow>) {
    (VERSION, vec![NativeRow::of(&[("major", crate::row::Val::Int(major))])])
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn recorded_version(answers: &Answers) -> Option<i64> {
    use crate::row::optional_signed_integer;
    match answers.first()? {
        (parts, rows) if *parts == VERSION => optional_signed_integer(&rows[0], "major").unwrap(),
        _ => None,
    }
}

#[cfg(any(test, feature = "native-test-support"))]
const REFUSAL: &str = "the login may not read this";

/// The answer to a statement that the server refuses. The read then goes on with another one.
#[cfg(any(test, feature = "native-test-support"))]
pub fn refused() -> Vec<NativeRow> {
    vec![NativeRow::of(&[(REFUSAL, crate::row::Val::Null)])]
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn is_refusal(rows: &[NativeRow]) -> bool {
    rows.iter().any(|row| row.get(REFUSAL).is_some())
}
