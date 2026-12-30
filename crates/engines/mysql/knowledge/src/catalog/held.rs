//! The tables that a change holds for itself, in a statement about the catalog of MySQL 8.
use crate::reads::Flavor;

/// Whether a statement asks for the size and the next number of a table that a change holds for itself.
///
/// MySQL 8 opens a table to say them. It waits for each one that is held, up to the time limit for locks, and then says
/// `NO_TABLE`. A change that renames many tables holds all of them until it has the last one, so the whole statement would
/// end at its own time limit. Every other server gets the same statement for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldTables {
    /// Such a table has only its name. The server shows them to a login that may read `performance_schema`.
    LeftOut,
    Asked,
}

/// What MySQL 8 says for the number of rows of a table that it couldn't open, with a size of 0 bytes, and for the first
/// column of an index of it. A change that began after the server had listed the held tables can still lead to it.
pub(crate) const NO_TABLE: u64 = u32::MAX as u64;

impl HeldTables {
    pub(crate) const ALL: [Self; 2] = [Self::LeftOut, Self::Asked];

    pub(crate) fn exist_on(flavor: Flavor, version: &str) -> bool {
        flavor == Flavor::Mysql && culprit_model::version_at_least(version, [8, 0, 0])
    }

    /// For a statement whose rows are about the tables in the view `from`.
    pub(crate) fn of(self, flavor: Flavor, version: &str, from: &'static str) -> Held {
        Held { from, are_left_out: Self::exist_on(flavor, version) && self == Self::LeftOut }
    }
}

pub(crate) struct Held {
    from: &'static str,
    pub(crate) are_left_out: bool,
}

impl Held {
    pub(crate) fn join(&self) -> String {
        if !self.are_left_out {
            return String::new();
        }
        let from = self.from;
        format!(
            "LEFT JOIN (SELECT DISTINCT CAST(OBJECT_SCHEMA AS BINARY) AS its_schema, CAST(OBJECT_NAME AS BINARY) AS its_name
        FROM performance_schema.metadata_locks
        WHERE OBJECT_TYPE='TABLE' AND LOCK_TYPE='EXCLUSIVE' AND LOCK_STATUS='GRANTED') held
        ON held.its_schema=CAST({from}.TABLE_SCHEMA AS BINARY) AND held.its_name=CAST({from}.TABLE_NAME AS BINARY)"
        )
    }

    /// The server doesn't open the table for the part of an `IF` that it doesn't need.
    pub(crate) fn unless_held(&self, column: &str) -> String {
        let column = format!("{}.{column}", self.from);
        if self.are_left_out { format!("IF(held.its_name IS NULL, {column}, NULL)") } else { column }
    }
}
