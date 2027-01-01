//! What a read has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
#[cfg(any(test, feature = "native-test-support"))]
use super::Answers;
use super::DeclaredRead;
use crate::capture_recipes::{CaptureLimit, Selects, Uses};
use crate::dataset::{DatabaseAnalysis, MssqlDataset};
use crate::facts::MssqlFact;
use crate::rights::Rights;
use crate::row::NativeRow;
use crate::safety::DeclaredSql;
use crate::subject::Identity;
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    declared_reads::{OnStandby, ReadId, ReadRow, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};
use serde::{Serialize, de::DeserializeOwned};

/// One read of SQL Server, whatever its form.
pub trait DeclaredRecipe: Sized + Send + Sync + 'static {
    const RECIPE: Recipe<Self>;
    /// What a server answered. More than one if the server's version or rights change the statements. The tests run the
    /// read against each of them, so a read without one doesn't compile there.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers>;
    /// A part of what this read, and no other one, makes of a recording: some fields of a saved row or of its capture, and
    /// one of their values is in the recording itself. So a test fails when the read asks, decodes or saves something else.
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value;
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
    pub rights: Rights,
    pub without_rights: WithoutRights,
    /// What only a part of the answer needs. Without it that part is missing, and everything else in the answer stays.
    pub parts: &'static [PartWithRights],
    pub limit: CaptureLimit,
    pub cost: Cost,
    pub repeats: Repeats,
    /// What a copy of the database answers that nobody can write to: a replica, a snapshot, or one that is set to read-only.
    pub on_standby: OnStandby,
    /// Whether it comes with a built-in profile that admits its statements. Without one its cost is unqualified.
    pub builtin_safety: bool,
    /// Whether a cost that was measured on a server can admit it, which only a baseline has.
    pub measured_profile: bool,
    /// Every statement that it can send.
    pub sql: DeclaredSql,
}

impl<Read> Recipe<Read> {
    pub(super) const fn is_sound(&self, selects: Selects) {
        self.repeats.assert_fits(self.purpose, matches!(selects, Selects::Dataset(DatasetFields::Native(_))));
        assert!(
            matches!(self.without_rights, WithoutRights::ObjectsHidden) == self.rights.show_every_object(),
            "a read of objects declares the right to see them, and only such a read says that they can be hidden"
        );
        assert!(
            self.builtin_safety != matches!(self.cost, Cost::Unmeasured(_)),
            "`Cost::Unmeasured` is for a read without an approval, and only for that"
        );
        let mut at = 0;
        while at < self.parts.len() {
            let PartWithRights { rights, lacks, .. } = &self.parts[at];
            assert!(!rights.is_empty() && !lacks.is_empty(), "a part says which right shows it, and what it is");
            assert!(
                !(rights.show_every_object() && self.rights.show_every_object()),
                "without a right that the whole read needs, more than a part is missing"
            );
            at += 1;
        }
    }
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
    /// The same, but it was approved before anybody asked for numbers. `dev/budgets.py` counts these, and they only get fewer.
    ApprovedUnmeasured(&'static str),
    /// Nobody measured it either, but its SQL shows that it writes no log. So only the limit of the log lets it through. Only
    /// for a read that can't be measured, because no server that answers it can be set up for that. With that reason.
    UnmeasuredButWritesNoLog(&'static str),
}

/// Why nobody can measure a read before a customer's server answers it. `dev/budgets.py` counts these by themselves.
pub const ONLY_AZURE: &str = "only Azure answers it";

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
    pub rights: Rights,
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

/// Whether a saved row counts without the process of the server that it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Process {
    /// The rows are in the memory of one process, and each start and each replica has others.
    Required,
    /// The capture names the process if the server says it, which Azure SQL Database doesn't.
    IfKnown,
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
