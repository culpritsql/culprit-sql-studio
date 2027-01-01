//! Two sessions change the same two rows, each in another order, and InnoDB ends one of them.
use super::*;
use chrono::{DateTime, Utc};

const KIND: &str = "Deadlock";
/// InnoDB prints the time of the server's own zone.
const AHEAD_OF_UTC: u64 = 2 * 60 * 60;
/// The server had one soon after its start, and keeps it as its latest one. A server that runs for less than an hour had
/// none.
const AN_OLD_ONE: u64 = 60;
const IS_OLD_AFTER: u64 = 60 * 60;

/// A transaction that has the row of one table and waits for that of the other.
struct Party {
    place: usize,
    transaction: u64,
    thread: u64,
    host: &'static str,
    changes: &'static str,
    has: &'static str,
}

const PARTIES: [Party; 2] = [
    Party {
        place: 1,
        transaction: 2_321,
        thread: 74,
        host: "web-1",
        changes: "UPDATE customers SET state = 'paid' WHERE id = 4711",
        has: "orders",
    },
    Party {
        place: 2,
        transaction: 2_322,
        thread: 75,
        host: "web-2",
        changes: "UPDATE orders SET state = 'sent' WHERE id = 4711",
        has: "customers",
    },
];

/// The lock on one row, with a value of that row.
fn row_lock(table: &str, transaction: u64, ends: &str) -> String {
    format!(
        "RECORD LOCKS space id 6 page no 8 n bits 360 index PRIMARY of table `shop`.`{table}` trx id {transaction} lock_mode X \
         locks rec but not gap{ends}\nRecord lock, heap no 2 PHYSICAL RECORD: n_fields 7; compact format; info bits 0\n \
         3: len 7; hex 70656e64696e67; asc pending;;\n\n"
    )
}

impl Party {
    fn printed(&self, other: &Self, flavor: Flavor) -> String {
        let Self { place, transaction, thread, host, changes, has } = self;
        let is_mysql = flavor == Flavor::Mysql;
        let (server, state) = if is_mysql { ("MySQL", "updating") } else { ("MariaDB", "Updating") };
        let begins = format!(
            "*** ({place}) TRANSACTION:\nTRANSACTION {transaction}, ACTIVE 1 sec starting index read\n\
             mysql tables in use 1, locked 1\nLOCK WAIT 4 lock struct(s), heap size 1128, 2 row lock(s)\n\
             {server} thread id {thread}, OS thread handle 281472902020864, query id 4065{place} {host} shop {state}\n{changes}\n"
        );
        let waits = row_lock(other.has, *transaction, " waiting");
        if is_mysql {
            let own = row_lock(has, *transaction, "");
            return format!(
                "{begins}\n*** ({place}) HOLDS THE LOCK(S):\n{own}\n*** ({place}) WAITING FOR THIS LOCK TO BE GRANTED:\n{waits}\n"
            );
        }
        let conflicting = row_lock(other.has, other.transaction, "");
        format!("{begins}*** WAITING FOR THIS LOCK TO BE GRANTED:\n{waits}*** CONFLICTING WITH:\n{conflicting}\n")
    }
}

impl Server {
    /// When the latest one was, if the server has had one.
    fn latest_deadlock(&self, at: Moment) -> Option<DateTime<Utc>> {
        let new = at.lasts_from + 10;
        let up = if self.has(KIND) && at.up >= new {
            new
        } else if at.up >= IS_OLD_AFTER {
            AN_OLD_ONE
        } else {
            return None;
        };
        Some(DateTime::from_timestamp((at.started + up).try_into().unwrap(), 0).unwrap())
    }

    pub(super) fn innodb_status(&self, at: Moment) -> Rec {
        let printed = |when: DateTime<Utc>| {
            let local = (when + std::time::Duration::from_secs(AHEAD_OF_UTC)).format("%Y-%m-%d %H:%M:%S");
            let [first, second] = &PARTIES;
            format!(
                "------------------------\nLATEST DETECTED DEADLOCK\n------------------------\n{local} 0x7f3a5c1f8700\n{}{}\
                 *** WE ROLL BACK TRANSACTION (2)\n",
                first.printed(second, self.flavor()),
                second.printed(first, self.flavor())
            )
        };
        let deadlock = self.latest_deadlock(at).map(printed).unwrap_or_default();
        let status = format!("INNODB MONITOR OUTPUT\n{deadlock}------------\nTRANSACTIONS\n------------\n");
        Rec::from_values(vec![("status", status.into())])
    }

    /// The server turns the printed time into UTC.
    pub(super) fn when_printed(&self, at: Moment) -> Vec<Rec> {
        let utc = |when: DateTime<Utc>| when.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        self.latest_deadlock(at).map(|when| Rec::from_values(vec![("at", utc(when).into())])).into_iter().collect()
    }
}
