//! What an engine's hashes and keys say about a recorded query. Only its Knowledge knows their names and meaning.
use culprit_model::workload::family::{FamilyDifference, RecordedQuery};
use culprit_protocol::CountedSource;
use std::collections::BTreeMap;

pub trait RecordedStatements: Send + Sync {
    /// `None` when nobody can say which other queries this one belongs to, such as when its hash is missing.
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>>;

    /// The read of its counters whose hours can be ranked. `None` for an engine with a history of its own, and for one
    /// whose counters nobody ranks by the hour yet.
    fn counted_source(&self) -> Option<&'static CountedSource>;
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
}
