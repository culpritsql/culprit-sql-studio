//! Who waits for a lock of InnoDB, and who can have it, from the text of `SHOW ENGINE INNODB STATUS`.
//!
//! The text also has the statements of the application and the contents of its rows. An answer from here has only numbers
//! and the names of tables and indexes. If something can't be read, the answer says so without a word of the text.
use super::Blocker;
use culprit_protocol::TransactionWaitOwner;
use std::collections::BTreeMap;

const LIST: &str = "LIST OF TRANSACTIONS FOR EACH SESSION:";
/// The server gives 1 MiB at most. For more it leaves out the beginning of the list with its headline, puts this line there,
/// and goes on in the middle of a transaction. The list begins with the newest transactions, so the oldest are still in it.
/// The sources of MySQL 5.7, 8.0 and 8.4 and of MariaDB 10.6, 10.11 and 11.8 all do it in this way.
const CUT: &str = "... truncated...";
const END: &str = "END OF INNODB MONITOR OUTPUT";
const TRANSACTION: &str = "---TRANSACTION ";
const WAITS: &str = "------- TRX HAS BEEN WAITING ";
/// Only for a transaction that keeps a view of old rows at this moment.
const VIEW: &str = "Trx read view will not see trx with id ";

/// The transactions of the whole server that have locks of InnoDB or wait for one, all from one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusTransactions {
    pub waiting: Vec<WaitingTransaction>,
    /// Those that wait for no lock of InnoDB. Whoever waits is behind one of them, directly or behind others who wait. They
    /// can still wait for something else, for example for a table's definition or for `GET_LOCK()`.
    ///
    /// Nobody knows from here on which table one of them has its locks. The text lists them only with a setting that is
    /// off by default, and then ten at most.
    pub ahead: Vec<LockingTransaction>,
    /// What the list has for each session, except those of MySQL that only read.
    pub sessions: BTreeMap<u64, TransactionTimes>,
    /// The server left out the newest transactions, because there is a limit to its text. So more can wait than are listed.
    /// Whoever holds up the others is usually older than all of them, so that one is still here. A newer one that isn't can
    /// still be ahead as well.
    pub cut: bool,
    /// One of the transactions couldn't be read, or the text has no end. So nothing is known about who else is ahead.
    pub incomplete: bool,
    /// MySQL's text has no transaction that only reads, not even one that locked its rows with `LOCK IN SHARE MODE`. So
    /// the one that everybody waits for can be missing from it. MariaDB's text has them. Tried on 5.7.44 and 10.6.28.
    pub lacks_readers: bool,
}

/// The transaction of a session, with the same number and the same start as in InnoDB's list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionTimes {
    pub number: Option<u64>,
    pub age_seconds: Option<u64>,
    /// How long it has waited for a lock, in whole seconds on MySQL.
    pub waited_ms: Option<u64>,
}

impl TransactionTimes {
    pub(crate) fn age_ms(&self) -> Option<u64> {
        self.age_seconds.map(|seconds| seconds.saturating_mul(1_000))
    }

    /// With the session that works in it. `None` if none does.
    fn read(block: &[&str]) -> Option<(u64, Self)> {
        let (number, state) = block[0].strip_prefix(TRANSACTION)?.split_once(", ")?;
        // The session comes before its statement, and the wait after it. A text that ends here can have only a part of its
        // number.
        let session = block.iter().find_map(|line| {
            let (kind, rest) = line.split_once(" thread id ")?;
            let (session, _) = rest.split_once(',')?;
            ["MariaDB", "MySQL"].contains(&kind).then(|| session.parse().ok())?
        })?;
        let state = state.strip_prefix("ACTIVE (PREPARED) ").or_else(|| state.strip_prefix("ACTIVE "));
        let wait = block.iter().rposition(|line| line.starts_with(WAITS));
        let is_its_own = |wait: &usize| {
            block.get(wait + 1).is_some_and(|lock| WaitedLock::read(lock, block.get(wait + 2), number).is_some())
        };
        let times = Self {
            number: number.parse().ok(),
            age_seconds: state.and_then(first_number),
            waited_ms: wait.filter(is_its_own).and_then(|wait| waited_ms(block[wait])),
        };
        Some((session, times))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingTransaction {
    pub session: Option<u64>,
    /// For how long, in whole seconds on MySQL. `None` if the text doesn't say it.
    pub waited_ms: Option<u64>,
    /// `None` if the text doesn't say it.
    pub lock: Option<WaitedLock>,
}

/// What a transaction waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitedLock {
    pub database: String,
    pub table: String,
    /// `None` for a lock on the whole table, as for the next number of an `AUTO_INCREMENT` column.
    pub index: Option<String>,
    /// The row by the numbers of its tablespace, its page and its place there. InnoDB's list of the locks has the same
    /// ones. `None` for a lock on the whole table.
    pub place: Option<String>,
}

impl WaitedLock {
    /// In the words of the server's own list.
    pub fn kind(&self) -> &'static str {
        if self.index.is_some() { "RECORD" } else { "TABLE" }
    }

    pub fn object(&self) -> String {
        format!("{}.{}", self.database, self.table)
    }
}

/// A transaction that has locks and waits for none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockingTransaction {
    /// `None` for one of MariaDB that has only read. It has no number yet.
    pub number: Option<u64>,
    /// `None` if no session works in it. Then it was prepared for a two-phase commit, or it was open when the server
    /// stopped, or it's one of the server's own.
    pub session: Option<u64>,
    /// Prepared for a two-phase commit (`XA PREPARE`). Its session can still be there.
    pub prepared: bool,
    pub age_seconds: Option<u64>,
    /// On so many rows, as InnoDB counts them.
    pub row_locks: u64,
    /// So many entries in the undo log, about one for each changed row.
    pub changes: u64,
}

impl LockingTransaction {
    /// `None` if the text gives neither a session nor a number.
    pub fn blocker(&self) -> Option<Blocker> {
        if let Some(session) = self.session {
            return Some(Blocker::Session(session));
        }
        let owner = if self.prepared { TransactionWaitOwner::Prepared } else { TransactionWaitOwner::Recovery };
        Some(Blocker::Transaction { id: self.number?, owner })
    }
}

impl StatusTransactions {
    /// `None` if the text has no list of the transactions.
    pub fn read(text: &str) -> Option<Self> {
        let lines: Vec<&str> = text.lines().collect();
        let blocks = blocks(&lines)?;
        let ended = lines.iter().rev().take(3).any(|line| *line == END);
        let (cut, mut incomplete) = (lines.contains(&CUT), !ended);
        let (mut waiting, mut with_locks, mut lacks_readers) = (Vec::new(), Vec::new(), false);
        let mut sessions = BTreeMap::new();
        for block in blocks {
            if let Some((session, times)) = TransactionTimes::read(block) {
                // A statement can have a whole transaction in it, and nobody can tell which of the two is the real one.
                let is_new = !sessions.contains_key(&session);
                sessions.insert(session, if is_new { times } else { TransactionTimes::default() });
            }
            lacks_readers |= block.iter().any(|line| line.starts_with("MySQL thread id "));
            match Listed::read(block) {
                Some(Listed::Waits(transaction)) => waiting.push(transaction),
                Some(Listed::HasLocks(transaction)) => with_locks.push(transaction),
                Some(Listed::HasNone) => {}
                None => incomplete = true,
            }
        }
        // Only a lock on a row can hold up somebody who waits for a row.
        let only_for_rows = waiting.iter().all(|one| one.lock.as_ref().is_some_and(|lock| lock.index.is_some()));
        with_locks.retain(|one| one.row_locks > 0 || !only_for_rows);
        Some(Self { waiting, ahead: with_locks, sessions, cut, incomplete, lacks_readers })
    }

    /// Whether the text has everybody who waits.
    pub fn has_everybody_who_waits(&self) -> bool {
        !self.cut && !self.incomplete
    }

    /// The one transaction that everybody who waits is behind. `None` if the text leaves open who it is.
    pub fn only_one_ahead(&self) -> Option<&LockingTransaction> {
        self.only_candidate().filter(|_| !self.lacks_readers && !self.cut)
    }

    /// The only one in the text that everybody who waits can be behind.
    pub fn only_candidate(&self) -> Option<&LockingTransaction> {
        match self.ahead.as_slice() {
            [only] if !self.incomplete => Some(only),
            _ => None,
        }
    }
}

/// The lines of each transaction in the list. `None` if the text has no list.
fn blocks<'a>(lines: &'a [&'a str]) -> Option<impl Iterator<Item = &'a [&'a str]>> {
    // A statement can have lines like the server's own. The first one here is never later than the real one. So a
    // statement can add a transaction that doesn't exist, but it can't hide one.
    let start = lines.iter().position(|line| [LIST, CUT].contains(line))?;
    // What stands before the first headline is the rest of a transaction that was cut.
    let blocks = lines[start + 1..].chunk_by(|_, next| !next.starts_with(TRANSACTION));
    Some(blocks.filter(|block| block[0].starts_with(TRANSACTION)))
}

/// A session whose transaction keeps a view of old rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedView {
    pub session: u64,
    pub age_seconds: u64,
}

/// The oldest one. It's also in a text that the server cut, because that lacks only the newest. MySQL's text never has one:
/// it leaves out whoever only reads.
pub fn oldest_view(text: &str) -> Option<ListedView> {
    let lines: Vec<&str> = text.lines().collect();
    let views = blocks(&lines)?.filter(|block| block.iter().any(|line| line.starts_with(VIEW)));
    let view = |block: &[&str]| {
        let (_, state) = block[0].strip_prefix(TRANSACTION)?.split_once(", ")?;
        // The session comes before its statement.
        let session = block.iter().find_map(|line| line.strip_prefix("MariaDB thread id "))?;
        Some(ListedView { session: first_number(session)?, age_seconds: first_number(state.strip_prefix("ACTIVE ")?)? })
    };
    views.filter_map(view).max_by_key(|view| view.age_seconds)
}

enum Listed {
    Waits(WaitingTransaction),
    HasLocks(LockingTransaction),
    HasNone,
}

impl Listed {
    /// The lines of one transaction. Its statement comes after the numbers and the session, and before the wait. So only
    /// the wait is looked for from the end.
    fn read(block: &[&str]) -> Option<Self> {
        let (number, state) = block[0].strip_prefix(TRANSACTION)?.split_once(", ")?;
        let at = block.iter().position(|line| line.contains(" lock struct(s), heap size "))?;
        let (before, after) = block[at].split_once(" lock struct(s), ")?;
        let locks = last_number(before)?;
        if locks == 0 {
            return Some(Self::HasNone);
        }
        let session = match block.get(at + 1).and_then(|line| line.split_once(" thread id ")) {
            Some(("MariaDB" | "MySQL", rest)) => Some(first_number(rest)?),
            _ => None,
        };
        if before.starts_with("LOCK WAIT ") {
            let wait = block.iter().rposition(|line| line.starts_with(WAITS));
            let lock = wait.and_then(|wait| WaitedLock::read(block.get(wait + 1)?, block.get(wait + 2), number));
            // Without its lock, the line belongs to somebody else's statement.
            let waited_ms = wait.filter(|_| lock.is_some()).and_then(|wait| waited_ms(block[wait]));
            return Some(Self::Waits(WaitingTransaction { session, waited_ms, lock }));
        }
        let prepared = state.strip_prefix("ACTIVE (PREPARED) ");
        Some(Self::HasLocks(LockingTransaction {
            number: number.parse().ok(),
            session,
            prepared: prepared.is_some(),
            age_seconds: prepared.or_else(|| state.strip_prefix("ACTIVE ")).and_then(first_number),
            row_locks: last_number(after.split_once(" row lock(s)")?.0)?,
            changes: after.split_once(" undo log entries ").map_or(Some(0), |(_, rest)| first_number(rest))?,
        }))
    }
}

impl WaitedLock {
    /// The line that describes the lock, and the one after it. The first names its transaction, so the line of another one
    /// isn't taken.
    fn read(line: &str, next: Option<&&str>, transaction: &str) -> Option<Self> {
        let (place, rest) = line.rsplit_once(" trx id ")?;
        if rest.split(' ').next() != Some(transaction) {
            return None;
        }
        let (index, names) = match place.strip_prefix("TABLE LOCK table ") {
            Some(names) => (None, names),
            None => {
                let (index, names) = place.strip_prefix("RECORD LOCKS ")?.split_once(" of table ")?;
                (Some(index.split_once(" index ")?.1.to_owned()), names)
            }
        };
        let (database, rest) = quoted(names)?;
        let (table, rest) = quoted(rest.strip_prefix('.')?)?;
        let place = index.as_ref().and_then(|_| row_place(place, next?));
        (rest.is_empty() || rest.starts_with(" /* Partition ")).then_some(Self { database, table, index, place })
    }
}

/// The first line has the tablespace and the page, and the second one the place of the row.
fn row_place(line: &str, next: &str) -> Option<String> {
    let (space, rest) = line.strip_prefix("RECORD LOCKS space id ")?.split_once(" page no ")?;
    let row = next.strip_prefix("Record lock, heap no ")?;
    Some(format!("{}:{}:{}", first_number(space)?, first_number(rest)?, first_number(row)?))
}

/// MySQL prints seconds, and MariaDB microseconds.
fn waited_ms(line: &str) -> Option<u64> {
    let (time, _) = line.strip_prefix(WAITS)?.split_once(" FOR THIS LOCK")?;
    match time.split_once(' ')? {
        (seconds, "SEC") => seconds.parse::<u64>().ok()?.checked_mul(1_000),
        (micros, "us") => Some(micros.parse::<u64>().ok()? / 1_000),
        _ => None,
    }
}

/// The name between backticks at the beginning, and what comes after it. A backtick in the name is written twice.
fn quoted(text: &str) -> Option<(String, &str)> {
    let (mut name, mut rest) = (String::new(), text.strip_prefix('`')?);
    loop {
        let (part, after) = rest.split_once('`')?;
        name.push_str(part);
        let Some(more) = after.strip_prefix('`') else { return Some((name, after)) };
        name.push('`');
        rest = more;
    }
}

fn first_number(text: &str) -> Option<u64> {
    text.split(|char: char| !char.is_ascii_digit()).next()?.parse().ok()
}

fn last_number(text: &str) -> Option<u64> {
    text.rsplit(' ').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A whole text around these transactions, with a deadlock before the list as the server remembers it.
    fn text(transactions: &[&str]) -> String {
        format!(
            "\n=====================================\n2026-12-26 21:01:10 0xffff64 INNODB MONITOR OUTPUT\n\
             ------------------------\nLATEST DETECTED DEADLOCK\n------------------------\n*** (1) TRANSACTION:\n\
             TRANSACTION 40, ACTIVE 1 sec starting index read\nLOCK WAIT 4 lock struct(s), heap size 1128, 2 row lock(s)\n\
             MariaDB thread id 3, OS thread handle 281472325, query id 12 10.0.0.1 app Updating\nUPDATE t SET v=9\n\
             ------------\nTRANSACTIONS\n------------\nTrx id counter 60\nHistory list length 0\n{LIST}\n{}\
             --------\nFILE I/O\n--------\nPending flushes (fsync) log: 0; buffer pool: 0\n\
             ----------------------------\n{END}\n============================\n",
            transactions.concat()
        )
    }

    const ONLY_READS: &str = "---TRANSACTION (0xffff641c4100), ACTIVE 1 sec
0 lock struct(s), heap size 1128, 0 row lock(s)
MariaDB thread id 11, OS thread handle 281472325537792, query id 33 10.0.0.1 app
Trx read view will not see trx with id >= 57, sees < 57
";
    const WAITS_ON_MARIADB: &str = "---TRANSACTION 58, ACTIVE 2 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 2 lock struct(s), heap size 1128, 1 row lock(s)
MariaDB thread id 9, OS thread handle 281472360194048, query id 28 10.0.0.1 app Updating
UPDATE t SET v=2 WHERE id=1
------- TRX HAS BEEN WAITING 2015583 us FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 5 page no 3 n bits 320 index PRIMARY of table `probe`.`t` trx id 58 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 5; compact format; info bits 0
 0: len 4; hex 80000001; asc     ;;
 1: len 5; hex 706c61696e; asc plain;;

------------------
";
    const WAITS_ON_MYSQL: &str = "---TRANSACTION 2805, ACTIVE 38 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 2 lock struct(s), heap size 1136, 1 row lock(s)
MySQL thread id 1005, OS thread handle 140729155426048, query id 1020 10.0.0.1 app updating
UPDATE t SET v=2 WHERE id=1
------- TRX HAS BEEN WAITING 38 SEC FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 24 page no 3 n bits 72 index PRIMARY of table `probe`.`t` trx id 2805 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 4; compact format; info bits 0
 0: len 4; hex 80000001; asc     ;;

------------------
";
    const HAS_THE_ROW: &str = "---TRANSACTION 57, ACTIVE 90 sec
2 lock struct(s), heap size 1128, 1 row lock(s), undo log entries 3
MariaDB thread id 8, OS thread handle 281472360562688, query id 26 10.0.0.1 app
";
    const ONLY_OPENED_A_TABLE: &str = "---TRANSACTION 56, ACTIVE 4 sec
1 lock struct(s), heap size 1128, 0 row lock(s)
MariaDB thread id 7, OS thread handle 281472360562688, query id 24 10.0.0.1 app
";
    const PREPARED: &str = "---TRANSACTION 92, ACTIVE (PREPARED) 3 sec
2 lock struct(s), heap size 1128, 1 row lock(s), undo log entries 1
";

    fn read(transactions: &[&str]) -> StatusTransactions {
        StatusTransactions::read(&text(transactions)).unwrap()
    }

    fn row_of_t() -> Option<WaitedLock> {
        row_at("5:3:2")
    }

    fn row_at(place: &str) -> Option<WaitedLock> {
        let (table, index, place) = ("t".into(), Some("PRIMARY".into()), Some(place.into()));
        Some(WaitedLock { database: "probe".into(), table, index, place })
    }

    fn waits(session: u64, waited_ms: u64, place: &str) -> WaitingTransaction {
        WaitingTransaction { session: Some(session), waited_ms: Some(waited_ms), lock: row_at(place) }
    }

    #[test]
    fn the_only_transaction_with_a_row_that_waits_for_none_is_ahead_of_everybody() {
        let read = read(&[ONLY_READS, WAITS_ON_MARIADB, ONLY_OPENED_A_TABLE, HAS_THE_ROW]);
        assert_eq!(read.waiting, [waits(9, 2_015, "5:3:2")]);
        let holder = LockingTransaction {
            number: Some(57),
            session: Some(8),
            prepared: false,
            age_seconds: Some(90),
            row_locks: 1,
            changes: 3,
        };
        assert_eq!(read.only_one_ahead(), Some(&holder));
        assert_eq!(read.ahead, [holder]);
    }

    #[test]
    fn the_oldest_transaction_with_a_view_is_found_also_in_a_cut_text() {
        let old = ONLY_READS.replace("ACTIVE 1 sec", "ACTIVE 900 sec").replace("thread id 11", "thread id 12");
        let whole = text(&[ONLY_READS, WAITS_ON_MARIADB, HAS_THE_ROW, &old]);
        let oldest = Some(ListedView { session: 12, age_seconds: 900 });
        assert_eq!(oldest_view(&whole), oldest);
        let (_, end) = whole.split_once("ACTIVE 90 sec").unwrap();
        assert_eq!(oldest_view(&format!("{CUT}\n ACTIVE 90 sec{end}")), oldest);
        assert_eq!(oldest_view(&text(&[HAS_THE_ROW, ONLY_OPENED_A_TABLE])), None, "it has a row and no view");
        assert_eq!(oldest_view("something else"), None);
    }

    /// On 5.7.44, two sessions had read the row with `LOCK IN SHARE MODE`, and the text named only the one that waited for
    /// them. Somebody with another row would then be the only one left.
    #[test]
    fn a_text_of_mysql_never_proves_who_is_ahead() {
        let holder = HAS_THE_ROW.replace("MariaDB thread", "MySQL thread");
        let read = read(&[WAITS_ON_MYSQL, &holder]);
        assert_eq!(read.waiting, [waits(1_005, 38_000, "24:3:2")]);
        assert_eq!(read.ahead.iter().map(|one| one.session).collect::<Vec<_>>(), [Some(8)]);
        assert!(read.lacks_readers && !read.incomplete && read.only_one_ahead().is_none());
    }

    #[test]
    fn a_prepared_transaction_without_a_session_is_named_as_one() {
        let read = read(&[WAITS_ON_MARIADB, PREPARED]);
        let only = read.only_one_ahead().unwrap();
        assert_eq!((only.number, only.session, only.prepared, only.age_seconds), (Some(92), None, true, Some(3)));
    }

    #[test]
    fn two_transactions_with_rows_leave_open_who_is_ahead() {
        let read = read(&[WAITS_ON_MARIADB, HAS_THE_ROW, PREPARED]);
        assert_eq!(read.ahead.iter().map(|one| one.session).collect::<Vec<_>>(), [Some(8), None]);
        assert!(!read.incomplete && read.only_one_ahead().is_none());
    }

    /// The next number of an `AUTO_INCREMENT` column is guarded by a lock on the table. Whoever has it can be without a row.
    #[test]
    fn whoever_waits_for_a_table_can_be_behind_a_transaction_without_rows() {
        let waits = WAITS_ON_MARIADB.replace(
            "RECORD LOCKS space id 5 page no 3 n bits 320 index PRIMARY of table `probe`.`t` trx id 58 lock_mode X locks rec but not gap waiting",
            "TABLE LOCK table `probe`.`t` trx id 58 lock mode AUTO-INC waiting",
        );
        let read = read(&[&waits, ONLY_OPENED_A_TABLE, HAS_THE_ROW]);
        assert_eq!(
            read.waiting[0].lock.as_ref().map(|lock| (lock.table.as_str(), lock.index.as_ref())),
            Some(("t", None))
        );
        assert_eq!(read.waiting[0].lock.as_ref().unwrap().place, None, "no row was asked for");
        assert_eq!(read.ahead.iter().map(|one| one.session).collect::<Vec<_>>(), [Some(7), Some(8)]);
    }

    /// The server leaves out the headline and the newest transactions, and begins again in the middle of one.
    #[test]
    fn a_cut_text_never_proves_who_is_ahead() {
        let whole = text(&[WAITS_ON_MARIADB, WAITS_ON_MYSQL, HAS_THE_ROW]);
        let (before, list) = whole.split_once(LIST).unwrap();
        let cut = format!("{before}{CUT}\n{}", &list[list.find("query id 28").unwrap()..]);
        let read = StatusTransactions::read(&cut).unwrap();
        assert_eq!(read.waiting.iter().map(|one| one.session).collect::<Vec<_>>(), [Some(1_005)]);
        assert_eq!(read.ahead.iter().map(|one| one.session).collect::<Vec<_>>(), [Some(8)]);
        assert!(read.cut && !read.has_everybody_who_waits() && read.only_one_ahead().is_none());
        assert_eq!(read.only_candidate().unwrap().session, Some(8), "the oldest one is still there");

        let without_an_end = whole.split_once(END).unwrap().0;
        let read = StatusTransactions::read(without_an_end).unwrap();
        assert!(read.incomplete && !read.has_everybody_who_waits() && read.only_candidate().is_none());
    }

    #[test]
    fn a_transaction_that_cannot_be_read_makes_the_answer_incomplete() {
        let unknown = HAS_THE_ROW.replace("2 lock struct(s)", "some lock struct(s)");
        let read = read(&[WAITS_ON_MARIADB, &unknown, PREPARED]);
        assert!(read.incomplete && read.only_one_ahead().is_none());
        assert!(StatusTransactions::read("SKIP LOCK INFO PRINTING").is_none());
    }

    /// A statement and a row can have anything in them, also lines like the server's own.
    #[test]
    fn a_statement_can_neither_hide_whoever_has_the_row_nor_leave_with_the_answer() {
        const LINES: &str = "MARKED STATEMENT
------- TRX HAS BEEN WAITING 5 SEC FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 1 page no 3 n bits 72 index MARKED of table `MARKED`.`MARKED` trx id 1 lock_mode X waiting
9 lock struct(s), heap size 1128, 0 row lock(s)
MariaDB thread id 4242, OS thread handle 1, query id 1 MARKED";
        let busy = HAS_THE_ROW.to_owned() + LINES + "\n";
        let waits = WAITS_ON_MARIADB.replace("UPDATE t SET v=2 WHERE id=1", LINES).replace("plain", "MARKED ROW");
        let answer = read(&[&waits, &busy]);
        assert_eq!(answer.only_one_ahead().unwrap().session, Some(8));
        assert_eq!((answer.waiting[0].session, answer.waiting[0].waited_ms), (Some(9), Some(2_015)));
        assert_eq!(answer.waiting[0].lock, row_of_t());
        assert!(!format!("{answer:?}").contains("MARKED"));

        let pretends =
            LINES.to_owned() + "\n---TRANSACTION 77, ACTIVE 900 sec\n3 lock struct(s), heap size 1128, 9 row lock(s)";
        let waits = WAITS_ON_MARIADB.replace("UPDATE t SET v=2 WHERE id=1", &pretends);
        let answer = read(&[&waits, &busy]);
        assert!(answer.ahead.iter().any(|one| one.session == Some(8)));
        assert!(answer.only_one_ahead().is_none(), "One more could be ahead, so nothing is proven");
        assert!(!format!("{answer:?}").contains("MARKED"));
    }

    #[test]
    fn each_session_has_the_number_the_age_and_the_wait_of_its_transaction() {
        let of = |number, age: u64, waited_ms| TransactionTimes { number, age_seconds: Some(age), waited_ms };
        let read = |blocks: &[&str]| read(blocks).sessions.into_iter().collect::<Vec<_>>();
        assert_eq!(
            read(&[ONLY_READS, WAITS_ON_MYSQL, HAS_THE_ROW, PREPARED]),
            [(8, of(Some(57), 90, None)), (11, of(None, 1, None)), (1005, of(Some(2805), 38, Some(38_000)))]
        );
        assert_eq!(read(&[WAITS_ON_MARIADB]), [(9, of(Some(58), 2, Some(2_015)))]);
        let prepared = PREPARED.to_owned() + "MySQL thread id 12, OS thread handle 1, query id 1 10.0.0.1 app\n";
        assert_eq!(read(&[&prepared]), [(12, of(Some(92), 3, None))], "its session is still there");

        // The line of a wait inside a statement names another transaction, or none.
        let pretends = HAS_THE_ROW.to_owned() + "------- TRX HAS BEEN WAITING 5 SEC FOR THIS LOCK TO BE GRANTED:\n";
        assert_eq!(read(&[&pretends]), [(8, of(Some(57), 90, None))]);
        let twice = [HAS_THE_ROW, &HAS_THE_ROW.replace("ACTIVE 90 sec", "ACTIVE 900 sec"), HAS_THE_ROW];
        assert_eq!(read(&twice), [(8, TransactionTimes::default())], "a statement can have a transaction in it");
    }

    /// The server ends its text at 1 MiB, mostly in the middle of a transaction. None of what is left may stand for another one.
    #[test]
    fn a_text_that_ends_anywhere_gives_no_session_a_wrong_time() {
        let whole = text(&[WAITS_ON_MYSQL, HAS_THE_ROW, ONLY_READS]);
        let all = StatusTransactions::read(&whole).unwrap().sessions;
        assert_eq!(all.len(), 3);
        let (before, list) = whole.split_once(LIST).unwrap();
        for at in 0..=list.len() {
            let without_the_newest = StatusTransactions::read(&format!("{before}{CUT}\n{}", &list[at..])).unwrap();
            assert!(without_the_newest.cut);
            let without_the_end = StatusTransactions::read(&format!("{before}{LIST}{}", &list[..at])).unwrap();
            for (session, times) in without_the_newest.sessions {
                assert_eq!(times, all[&session], "{at}");
            }
            for (session, times) in without_the_end.sessions {
                // Its wait can be behind the end, and then nobody says for how long.
                let waited_ms = times.waited_ms.and(all[&session].waited_ms);
                assert_eq!(times, TransactionTimes { waited_ms, ..all[&session] }, "{at}");
            }
        }
    }

    #[test]
    fn names_are_read_as_somebody_gave_them() {
        let named = |place: &str| {
            WaitedLock::read(
                &format!("RECORD LOCKS space id 5 page no 3 n bits 72 index {place} trx id 58 lock_mode X waiting"),
                None,
                "58",
            )
        };
        let names = |lock: WaitedLock| (lock.database, lock.table, lock.index.unwrap());
        assert_eq!(
            named("by day of table `my db`.`odd ``name.x` /* Partition `p1` */").map(names),
            Some(("my db".into(), "odd `name.x".into(), "by day".into()))
        );
        for unclear in
            ["PRIMARY of table probe.t", "PRIMARY of table `probe`", "a of table b of table `probe`.`t`", "PRIMARY"]
        {
            assert_eq!(named(unclear), None, "{unclear}");
        }
        assert_eq!(
            WaitedLock::read("RECORD LOCKS index a of table `b`.`c` trx id 59 lock_mode X waiting", None, "58"),
            None
        );
    }
}
