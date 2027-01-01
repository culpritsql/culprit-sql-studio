//! How a statement compares the name of a database or of a table.
//!
//! `shop`, `Shop` and `shóp` can be three databases, and `stock` and `Stock` two tables in one of them. The server tells them
//! apart by their bytes. But the columns of its lists compare like words, without case and accents: whoever asks for `shop`
//! gets the sessions, statements and locks of all three. So
//!
//! - a statement compares a name as `BINARY`: `SCHEMA_NAME=CAST(? AS BINARY)`. The server uses its index for that as well, and
//!   on MySQL 8.4 it took the same 20 ms for 8,800 statements.
//! - a list that is joined or grouped by a name, or that names each only once, has it as `CAST(OBJECT_NAME AS BINARY) AS
//!   exact_name`.
//! - a statement that gives the whole key of a unique index also needs `USE INDEX ()`. See
//!   [`digest_errors_sql`](crate::scan::signals::digest_errors_sql).
//!
//! A server can also ignore the case of names. Then most of its lists have `shop` for the database `Shop`, see [`Names`].
use crate::{
    catalog::{RESOLVE_SCHEMA, innodb_schema_path},
    reads::{Flavor, NativeEvidenceRow, session::Rec},
};
use culprit_model::{Error, ErrorCode, Result, i18n::Message, message};
use std::collections::HashMap;

/// What the first statement of a connection reads about its database, `FROM` [`database`].
///
/// The name in capitals is only for a server whose disk ignores case, see [`has_another_name`].
pub(crate) const COLUMNS: &str =
    "n.database_name,@@lower_case_table_names AS names_case,LOWER(n.database_name) AS folded_name,
     IF(@@lower_case_file_system,UPPER(n.database_name),NULL) AS raised_name";

/// The database with the name that the catalog has for it. Bind the name that somebody gave Culprit.
pub(crate) fn database() -> String {
    format!("(SELECT ({RESOLVE_SCHEMA}) AS database_name) n")
}

/// How the lists of a server spell the name of its database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spelling {
    /// As the catalog has it. The server tells `shop` from `Shop`, or it keeps no name with a capital letter.
    Stored,
    /// The catalog has `Shop`, and most lists have this name in lower case. A server does so if its files are on a disk
    /// that ignores case, like a Mac's, or in a folder of such a disk that a container uses.
    Folded(String),
    /// The name has a letter that not every part of the server can fold, so its lists don't agree about it.
    RareLetter,
    /// The server didn't say whether it ignores the case of names.
    Unsaid,
}

impl Spelling {
    /// `row` has the [`COLUMNS`].
    pub(crate) fn of(row: &impl NativeEvidenceRow, database: &str, flavor: Flavor) -> Self {
        let setting = row.unsigned("names_case").ok().flatten();
        let [folded, raised] = ["folded_name", "raised_name"].map(|name| row.native_text(name).ok().flatten());
        let has_another_name =
            flavor == Flavor::Mariadb && raised.is_some_and(|raised| has_another_name(database, &raised));
        match (setting, folded) {
            (Some(0), _) => Self::Stored,
            (Some(1 | 2), Some(_)) if has_another_name => Self::RareLetter,
            (Some(1 | 2), Some(folded)) if folded != fold(database) => Self::RareLetter,
            (Some(1), Some(_)) => Self::Stored,
            (Some(2), Some(folded)) => Self::Folded(folded),
            _ => Self::Unsaid,
        }
    }
}

/// The name in lower case, letter by letter as the server does it.
///
/// Its table of letters is older than this one. On MySQL 8.0 and 8.4 and MariaDB 10.11 and 11.8, `LOWER()` of a name in the
/// catalog gave the same as this for 670 of the 1,153 letters that have two cases, and also for `İ`. It left the other 482
/// as they were, like the Cherokee ones or `ẞ`. Other lists of the same server do fold some of those.
fn fold(name: &str) -> String {
    let mut folded = String::with_capacity(name.len());
    for letter in name.chars() {
        match letter {
            'İ' => folded.push('i'),
            letter => folded.extend(letter.to_lowercase()),
        }
    }
    folded
}

/// Whether MariaDB also opens the database under a name that its lists don't turn into this one. `raised` is what its
/// `UPPER()` gives.
///
/// It opens whatever leads to the folder of the database. In the name of that folder `ƞ` is `@ra` and `Ƞ` is `@Ra`, so on a
/// disk that ignores case both lead there. But `LOWER()` leaves 16 such capitals as they are, and turns `Β` into `β` and
/// not into `ϐ`, whose capital it is too. A client that wrote the capital is then in a list under a name that nobody asked
/// for. MySQL refuses the other name.
fn has_another_name(database: &str, raised: &str) -> bool {
    let folder = |letter: &str| innodb_schema_path(letter).map(|code| code.to_ascii_lowercase());
    database.chars().zip(raised.chars()).any(|(letter, raised)| {
        let (letter, raised, capital) = (letter.to_string(), raised.to_string(), letter.to_uppercase().to_string());
        let comes_back = raised == capital && fold(&capital) == fold(&letter);
        !comes_back && folder(&letter) == folder(&capital)
    })
}

/// The names of one database and of its tables in the lists of its server.
#[derive(Clone, Copy)]
pub struct Names<'a> {
    pub database: &'a str,
    pub flavor: Flavor,
    pub spelling: &'a Spelling,
}

impl<'a> Names<'a> {
    /// The database in the lists of the sessions, the locks and the counters of tables, and in the slow log. MariaDB lists the
    /// sessions and the slow log as each client wrote it, see [`typed`].
    pub(crate) fn listed(self) -> Result<&'a str> {
        let database = self.database;
        match self.spelling {
            Spelling::Stored => Ok(database),
            Spelling::Folded(folded) => Ok(folded),
            Spelling::RareLetter => Err(unknown(message!("provider.mysql.names.rare_letter", database = database))),
            Spelling::Unsaid => Err(unknown(message!("provider.mysql.names.unsaid", database = database))),
        }
    }

    /// The database in the counters and the history of its statements. MariaDB counts the same statement under `Shop`, `shop`
    /// and `SHOP` if clients wrote the name in these ways, so none of its rows has the whole number.
    pub(crate) fn of_statements(self) -> Result<&'a str> {
        match (self.flavor, self.spelling) {
            (Flavor::Mariadb, Spelling::Folded(_)) => {
                Err(unknown(message!("provider.mysql.names.counted_apart", database = self.database)))
            }
            _ => self.listed(),
        }
    }

    /// The database in the lists of its routines and events. MariaDB keeps those in tables of its own, in lower case.
    pub(crate) fn of_programs(self) -> Result<&'a str> {
        match self.flavor {
            Flavor::Mysql => Ok(self.database),
            Flavor::Mariadb => self.listed(),
        }
    }

    /// Gives the database of these rows the name that the catalog has. Rows of another database stay as they are.
    pub(crate) fn as_in_the_catalog(self, rows: &mut [Rec], columns: &[&str]) -> Result<()> {
        let Spelling::Folded(folded) = self.spelling else { return Ok(()) };
        for row in rows {
            for column in columns {
                if row.has_column(column) && row.native_text(column)?.is_some_and(|name| fold(&name) == *folded) {
                    row.replace(column, self.database.into())?;
                }
            }
        }
        Ok(())
    }

    /// Whether the counters have its tables in lower case, and the catalog has them as somebody wrote them.
    pub(crate) fn tables_are_folded(self) -> bool {
        matches!(self.spelling, Spelling::Folded(_))
    }

    /// The tables of the catalog by the names that the counters have for them.
    pub(crate) fn tables(self, catalog: impl Iterator<Item = String>) -> CountedTables {
        if self.tables_are_folded() { CountedTables::folded(catalog) } else { CountedTables::Exact }
    }
}

/// Without this, `Stock` would look as if nobody had ever used it, because its counters are under `stock`.
pub(crate) enum CountedTables {
    Exact,
    Folded(HashMap<String, Option<String>>),
}

impl CountedTables {
    pub(crate) fn folded(catalog: impl Iterator<Item = String>) -> Self {
        let mut tables = HashMap::new();
        for table in catalog {
            // Such a server has no `stock` beside `Stock`. If it lists both all the same, nobody knows whose counters
            // these are. A list of indexes has the same table once for each of them.
            let only = tables.entry(fold(&table)).or_insert_with(|| Some(table.clone()));
            if only.as_ref() != Some(&table) {
                *only = None;
            }
        }
        Self::Folded(tables)
    }

    /// `None` if no table of the catalog has this name, or more than one.
    pub(crate) fn in_the_catalog(&self, counted: &str) -> Option<String> {
        match self {
            Self::Exact => Some(counted.to_owned()),
            Self::Folded(tables) => tables.get(counted).cloned().flatten(),
        }
    }
}

/// The names on a server that tells `shop` from `Shop`.
#[cfg(any(test, feature = "native-test-support"))]
pub fn stored(flavor: Flavor, database: &str) -> Names<'_> {
    Names { database, flavor, spelling: &Spelling::Stored }
}

fn unknown(reason: Message) -> Error {
    Error::new(ErrorCode::Unsupported, reason)
}

/// The database of a session or of a statement in the slow log, for the comparison with [`Names::listed`].
///
/// If a server only keeps the case of names, MariaDB has the name here as each client wrote it.
pub(crate) fn typed(flavor: Flavor, column: &str) -> String {
    match flavor {
        Flavor::Mysql => column.into(),
        Flavor::Mariadb => format!("IF(@@lower_case_table_names=2,LOWER({column}),{column})"),
    }
}

#[cfg(test)]
mod tests;
