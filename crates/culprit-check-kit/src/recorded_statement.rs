//! What an engine's hashes and keys say about a recorded query. Only its Knowledge knows their names and meaning.
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, NativeValue, UtcInstant,
    derived_diagnosis::DerivedPlanLink,
    request_code::NameLookup,
    workload::family::{FamilyDifference, RecordedQuery},
};
use culprit_protocol::CountedSource;
use std::collections::BTreeMap;

pub trait RecordedStatements: Send + Sync {
    /// `None` when nobody can say which other queries this one belongs to, such as when its hash is missing.
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>>;

    /// The read of its counters whose hours can be ranked. `None` for an engine with a history of its own, and for one
    /// whose counters nobody ranks by the hour yet.
    fn counted_source(&self) -> Option<&'static CountedSource>;

    /// Which recorded queries a running statement can be. `complete` says that these are all that the source had then.
    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries;

    /// `None` if nothing says that the statement ever ran with this plan.
    fn plan_of<'p>(&self, seen: &SeenRunning<'_>, plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>>;
}

/// What a poll saw of a statement while it was running. `None` is unknown and never says that there is none.
#[derive(Clone, Copy, Debug)]
pub struct SeenRunning<'s> {
    pub at: &'s UtcInstant,
    pub database: &'s str,
    /// What the engine's own history calls it.
    pub history_name: Option<&'s NativeIdentity>,
    /// The code that has it, and its place there.
    pub code: Option<&'s NativeIdentity>,
    pub query_hash: Option<&'s str>,
}

/// One query as its definition names it.
#[derive(Clone, Copy, Debug)]
pub struct RecordedName<'q> {
    pub query: &'q NativeQueryIdentity,
    /// What else the source recorded with the definition.
    pub context: &'q BTreeMap<String, NativeValue>,
}

/// The places of the queries that fit, from the strongest match to the weakest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoundQueries {
    Exact(usize),
    /// These have its text. Nothing says which one ran.
    Several(Vec<usize>),
    /// These have its hash, or its text with something else that differs or isn't known.
    Family(Vec<usize>),
    /// All queries were read, and none is this statement.
    NoMatch,
    /// The poll or the history lacks what a match needs.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedPlan<'p> {
    pub link: DerivedPlanLink,
    pub hash: Option<&'p str>,
    /// The plan that was compiled last is shown first.
    pub compiled_at: Option<&'p str>,
}

pub struct StatementIdentity<'q> {
    pub hash: StatementHash<'q>,
    pub text_key: TextKey<'q>,
    /// The statement itself, without a list of parameter declarations before it.
    pub text: Option<&'q str>,
    /// What else gave this query an ID of its own. A difference that isn't here is one that the engine doesn't record.
    pub told_apart_by: BTreeMap<FamilyDifference, &'q str>,
    /// The procedure, function or trigger that has the statement.
    pub object: Option<&'q str>,
    /// How to see its name, if the login of the reader may not.
    pub object_lookup: Option<NameLookup>,
    pub level: CallLevel,
}

/// Whether another statement called this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallLevel {
    TopLevel,
    /// The source counts its time in the time of its caller too.
    Nested,
    NotRecorded,
}

/// The same text can mean different tables: a name without a schema is looked up in the default schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StatementHash<'q> {
    /// It is another one when the names mean other tables.
    OfTables(&'q str),
    /// It only depends on the text. `schema` is where the names are looked up, and `None` when that isn't recorded.
    OfText { hash: &'q str, schema: Option<&'q str> },
    /// The source has no hash, so only the text says which statement it is.
    NotKept { schema: &'q str },
}

/// Two queries with the same key have the same text, even if the text of one hasn't arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextKey<'q> {
    Recorded(&'q str),
    /// The source has such a key, but not for this query.
    Missing,
    /// The engine has no such key.
    NotKept,
    /// The hash is made from the whole text without its values. So two queries with the same hash have the same text, and
    /// the text of one run can still look different, because it has values.
    IsTheHash,
}
