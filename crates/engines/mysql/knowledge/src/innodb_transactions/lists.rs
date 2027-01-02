//! InnoDB's own lists, and the one way to read them.
use super::{LOCK_WAIT, gaps};
use crate::{
    lock_capture::RowLockList,
    reads::{Flavor, NativeEvidenceRow},
};
use culprit_model::{Error, ErrorCode, Result, message};

/// The transactions' place in the reports.
pub const SOURCE: &str = "information_schema.innodb_trx";

pub(crate) const TRANSACTIONS: &str = "INNODB_TRX";
/// The locks that somebody waits for, and who waits for whom. MySQL 8 has them in `performance_schema.data_locks`.
pub(crate) const LOCKS: &str = "INNODB_LOCKS";
pub(crate) const LOCK_WAITS: &str = "INNODB_LOCK_WAITS";
/// All of them come from one copy. See [`crate::reads::innodb_copy`].
pub(crate) const NAMES: [&str; 3] = [TRANSACTIONS, LOCKS, LOCK_WAITS];

/// While more sessions than this wait for a row, Culprit doesn't ask MariaDB and MySQL 5.7 for the lists.
///
/// Both make a copy for whoever reads one of the three lists, with every waiter beside everybody ahead of it. Until the copy
/// is done, nobody else can change a row, not even one of another table. A time limit or a `LIMIT` doesn't end that
/// earlier. On MariaDB 10.6, somebody else's change took 15 ms with 100 waiting for one row, 30 ms with 200, 124 ms with 400
/// and 2.8 s with 1,000. MySQL 5.7 and MariaDB 11.8 took 2 to 7 s for 1,000, and MySQL 8 6 to 12 ms.
pub(crate) const LONG_QUEUE: u32 = 200;

/// A queue can get shorter while the server works on one statement. So the statement says that it had the list only if the
/// queue was clearly short, and otherwise that it did without.
pub(crate) const CLEARLY_SHORT: u32 = LONG_QUEUE - LONG_QUEUE / 10;

/// What reading InnoDB's lists does to a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InnodbLists {
    /// MySQL 8.
    Cheap,
    /// MariaDB and MySQL 5.7: everybody else waits until the copy is made.
    Dear(Flavor),
}

impl InnodbLists {
    /// A server whose version isn't known counts as one that everybody else has to wait for.
    pub fn of(flavor: Flavor, version: &str) -> Self {
        let is_known = version.starts_with(|first: char| first.is_ascii_digit());
        if is_known { RowLockList::of(flavor, version).lists(flavor) } else { Self::Dear(flavor) }
    }

    pub(super) fn flavor(self) -> Flavor {
        match self {
            Self::Cheap => Flavor::Mysql,
            Self::Dear(flavor) => flavor,
        }
    }

    /// The statement for one of the lists. Append `GROUP BY` or `LIMIT` to it, and join it only as a list of its own.
    ///
    /// The number of those who wait has to be asked for in this `WHERE`. The server looks at it before it makes the copy, so
    /// a long queue costs 3 to 9 ms. The condition of a `JOIN` or a `WHERE` outside comes too late: with 1,000 waiting,
    /// MySQL 5.7 made the whole copy first, in 2.1 s, and then used nothing of it. A query of its own before this one
    /// would leave time for the queue to grow.
    pub(crate) fn select(self, columns: &str, list: &str, condition: Option<&str>) -> String {
        let short = match self {
            Self::Cheap => None,
            Self::Dear(flavor) => Some(format!("{}<={LONG_QUEUE}", gaps::waits_now(flavor))),
        };
        let conditions: Vec<_> = short.as_deref().into_iter().chain(condition).collect();
        let only = if conditions.is_empty() { String::new() } else { format!(" WHERE {}", conditions.join(" AND ")) };
        format!("SELECT {columns} FROM information_schema.{list}{only}")
    }

    /// How many of those who wait the list has. `NULL` if the statement did without it.
    pub(crate) fn listed(self) -> String {
        let waits = format!("trx_state='{LOCK_WAIT}'");
        let count = self.select("COUNT(*)", TRANSACTIONS, Some(&waits));
        match self {
            Self::Cheap => format!("({count})"),
            Self::Dear(flavor) => format!("IF({}<={CLEARLY_SHORT},({count}),NULL)", gaps::waits_now(flavor)),
        }
    }

    /// `FROM` and the condition for a statement that reads one list and has to say so if the server did without it. Then the
    /// answer is one row in which `key` is `NULL`, with how many wait. `list` stands in parentheses and has a name, and
    /// `key` is a column that is never `NULL` in it.
    pub(crate) fn told(self, list: &str, key: &str, condition: &str) -> (String, String) {
        let Self::Dear(flavor) = self else { return (list.to_owned(), condition.to_owned()) };
        let (waits, now) = (gaps::waits_now(flavor), gaps::NOW);
        (
            format!("(SELECT {waits} AS {now}) queue LEFT JOIN {list} ON TRUE"),
            format!("({key} IS NOT NULL AND ({condition}) OR {key} IS NULL AND queue.{now}>{CLEARLY_SHORT})"),
        )
    }

    /// The column with how many wait, for a statement with [`Self::told`].
    pub(crate) fn waiting_column(self) -> String {
        match self {
            Self::Cheap => String::new(),
            Self::Dear(_) => format!(", queue.{}", gaps::NOW),
        }
    }
}

/// Refuses the answer to a statement with [`InnodbLists::told`] if the server did without the list.
pub(crate) fn was_read(row: &impl NativeEvidenceRow, key: &str) -> Result<()> {
    if gaps::waiting(row)?.is_some() && row.native_text(key)?.is_none() { Err(left_out()) } else { Ok(()) }
}

/// Why nobody knows who has a transaction open or waits for a row.
pub(crate) fn left_out() -> Error {
    Error::new(ErrorCode::Unsupported, message!("provider.mysql.locks.left_out"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::reads::session::{Rec, Value};
    use std::path::Path;

    /// The lists that a statement for this server reads, each with whether it does without it while many wait.
    pub(crate) fn lists_read(sql: &str, flavor: Flavor, version: &str) -> Vec<(&'static str, bool)> {
        let own = InnodbLists::of(flavor, version).select("1", "", None);
        let condition = own.strip_prefix("SELECT 1 FROM information_schema.").unwrap();
        let upper = sql.to_uppercase();
        let place = |name: &'static str| upper.match_indices(name).map(move |(at, _)| (name, at + name.len()));
        let is_whole =
            |(_, end): &(_, usize)| !sql[*end..].starts_with(|next: char| next.is_alphanumeric() || next == '_');
        let has_condition =
            |(name, end): (_, usize)| (name, !condition.is_empty() && sql[end..].starts_with(condition));
        NAMES.into_iter().flat_map(place).filter(is_whole).map(has_condition).collect()
    }

    #[test]
    fn only_servers_that_make_everybody_wait_are_asked_how_long_the_queue_is_first() {
        for (version, status) in [
            ("5.7.44", Some("performance_schema.global_status")),
            ("10.6.28-MariaDB", Some("information_schema.GLOBAL_STATUS")),
            ("11.8.9-MariaDB", Some("information_schema.GLOBAL_STATUS")),
            ("8.0.46", None),
            ("8.4.11", None),
            ("", Some("performance_schema.global_status")),
        ] {
            let lists = InnodbLists::of(Flavor::of_version(version), version);
            let sql = lists.select("trx_id", TRANSACTIONS, Some("trx_state='LOCK WAIT'"));
            let Some(status) = status else {
                assert_eq!(sql, "SELECT trx_id FROM information_schema.INNODB_TRX WHERE trx_state='LOCK WAIT'");
                continue;
            };
            let waits =
                format!("CAST(0 AS UNSIGNED),CAST(VARIABLE_VALUE AS UNSIGNED))) FROM {status} WHERE VARIABLE_NAME IN");
            assert!(sql.contains(&waits), "{version}: {sql}");
            assert!(
                sql.starts_with("SELECT trx_id FROM information_schema.INNODB_TRX WHERE (SELECT "),
                "{version}: {sql}"
            );
            assert!(sql.ends_with("'Threads_running'))<=200 AND trx_state='LOCK WAIT'"), "{version}: {sql}");
        }
    }

    /// A statement that read one of them on its own way would stop everybody else on MariaDB and MySQL 5.7. The names are
    /// in no other file, so a new statement has to come here.
    #[test]
    fn no_other_code_names_innodbs_lists() {
        let knowledge = Path::new(env!("CARGO_MANIFEST_DIR"));
        let owner = knowledge.join("src/innodb_transactions/lists.rs");
        let packages = knowledge.ancestors().nth(3).unwrap();
        let (mut folders, mut files, mut named) = (vec![packages.to_owned()], 0, Vec::new());
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if path == owner || name.contains("test") || name == "target" {
                    continue;
                }
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|kind| kind == "rs") {
                    files += 1;
                    let text = std::fs::read_to_string(&path).unwrap();
                    let shipped = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
                    let code = shipped.lines().filter(|line| !line.trim_start().starts_with("//"));
                    let names = |line: &str| NAMES.iter().any(|name| line.to_uppercase().contains(name));
                    named.extend(code.filter(|line| names(line)).map(|line| format!("{}: {line}", path.display())));
                }
            }
        }
        assert!(files > 1_000, "only {files} files were read");
        assert!(named.is_empty(), "{named:#?}");
    }

    #[test]
    fn an_answer_says_that_it_did_without_the_list_and_never_that_there_is_nobody() {
        let answer = |id: Value, waiting: Option<u64>| {
            let waiting = waiting.map(|waiting| (gaps::NOW, waiting.into()));
            Rec::from_values([("id", id)].into_iter().chain(waiting).collect())
        };
        assert!(was_read(&answer("421".into(), Some(3)), "id").is_ok());
        assert!(was_read(&answer("421".into(), None), "id").is_ok(), "MySQL 8 always makes its list");
        let error = was_read(&answer(Value::Null, Some(1_000)), "id").unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(
            error.message,
            "So many sessions wait for a row that this server would let nobody change a row while it makes its lists of the open transactions and their locks. So Culprit didn't ask for them. Who waits for a row, who has it and since when a transaction is open is unknown here."
        );

        let (from, only) = InnodbLists::Dear(Flavor::Mariadb).told("(SELECT 1 AS id) t", "t.id", "t.id>1 OR t.id=0");
        assert!(from.ends_with(") AS row_waits_now) queue LEFT JOIN (SELECT 1 AS id) t ON TRUE"), "{from}");
        assert_eq!(only, "(t.id IS NOT NULL AND (t.id>1 OR t.id=0) OR t.id IS NULL AND queue.row_waits_now>180)");
        let whole = InnodbLists::Cheap.told("(SELECT 1 AS id) t", "t.id", "TRUE");
        assert_eq!(whole, ("(SELECT 1 AS id) t".to_owned(), "TRUE".to_owned()));
    }
}
