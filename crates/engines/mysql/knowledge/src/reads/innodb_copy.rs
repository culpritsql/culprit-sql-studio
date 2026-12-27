//! InnoDB answers its lists of transactions and locks from one copy, which every session of the server shares. It makes
//! a new one only for a read that comes when nobody has read any of them for 100 ms. So two looks right after each other
//! are one look, and whoever reads them all the time keeps the copy as it is, for everybody.
//!
//! Tried on MariaDB 10.6 and MySQL 8.4: with a read every 20 ms, the lists never showed a transaction that had begun in
//! the meantime. With one every 150 ms, they had it at once.
use crate::innodb_transactions::lists::NAMES;
use std::time::Duration;

/// After so long without a read, the next one gets a new copy.
pub const RENEWED_AFTER: Duration = Duration::from_millis(110);
/// The longest that a question waits for that. Reads of the same server that belong to others can come in between.
pub const WAITS_AT_MOST: Duration = Duration::from_secs(1);

/// Whether a statement reads the copy. `sys.innodb_lock_waits` does as well.
pub fn is_read_by(sql: &str) -> bool {
    let sql = sql.to_ascii_uppercase();
    NAMES.iter().any(|list| sql.contains(list))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{innodb_transactions::lists::InnodbLists, lock_capture::RowLockList, reads::Flavor};

    /// A read that isn't known as one of them could come between the two looks of a question. No other code names the lists.
    #[test]
    fn every_statement_for_one_of_the_lists_is_known_to_read_the_copy() {
        for (flavor, version) in
            [(Flavor::Mysql, "8.4.6"), (Flavor::Mysql, "5.7.44"), (Flavor::Mariadb, "10.6.24-MariaDB")]
        {
            let lists = InnodbLists::of(flavor, version);
            for list in NAMES {
                assert!(is_read_by(&lists.select("1", list, None)), "{list} of {version}");
            }
            assert!(is_read_by(&RowLockList::of(flavor, version).sql(flavor)), "{version}");
        }
        assert!(is_read_by("select * from sys.innodb_lock_waits"));
        for sql in ["SHOW ENGINE INNODB STATUS", "SELECT * FROM performance_schema.data_lock_waits"] {
            assert!(!is_read_by(sql), "{sql}");
        }
    }

    #[test]
    fn only_mysql_8_lists_the_locks_as_they_are_now() {
        for (flavor, version, is_a_copy) in [
            (Flavor::Mysql, "8.0.46", false),
            (Flavor::Mysql, "5.7.44", true),
            (Flavor::Mariadb, "11.8.9-MariaDB", true),
            // Without a version, the newest list is asked for. So it depends on the list, and not on the server's age.
            (Flavor::Mysql, "", false),
        ] {
            assert_eq!(RowLockList::of(flavor, version).is_a_copy(), is_a_copy, "{version}");
        }
    }
}
