//! Which metadata lock makes another session wait. The rules come from trials on real servers:
//! `dev/mysql/table-lock-trials.py` writes down what a release did in `tried/`, and the tests below compare every rule
//! with every release. For a type that isn't among them the answer is that nobody knows.
//! What the locks are for: <https://dev.mysql.com/doc/refman/8.4/en/metadata-locking.html>
use crate::reads::Flavor;
use std::collections::BTreeSet;

/// Every kind of lock on a table that the trials asked for.
pub(crate) const MODES: [&str; 10] = [
    "SHARED",
    "SHARED_HIGH_PRIO",
    "SHARED_READ",
    "SHARED_WRITE",
    "SHARED_WRITE_LOW_PRIO",
    "SHARED_UPGRADABLE",
    "SHARED_READ_ONLY",
    "SHARED_NO_WRITE",
    "SHARED_NO_READ_WRITE",
    "EXCLUSIVE",
];

/// The same for a schema, for a routine, and for the locks that a backup takes on the whole server.
const ELSEWHERE: [&str; 3] = ["SHARED", "EXCLUSIVE", "INTENTION_EXCLUSIVE"];

/// MariaDB has one lock for every backup, with types of its own.
const BACKUPS: [&str; 5] = ["BACKUP_BLOCK_DDL", "BACKUP_FTWRL1", "BACKUP_TRANS_DML", "BACKUP_DDL", "BACKUP_COMMIT"];

/// What asks for a table after `FLUSH TABLES`. The server has no list of that, so Culprit writes it like one: whoever has
/// the table open has the lock [`OPENED`].
const FLUSHES: [&str; 3] = [OPEN, FLUSH, MAYBE_FLUSH];
pub(crate) const OPENED: &str = "OPENED";
/// Somebody who opens the table again. That has to wait until everybody has closed it who had it open.
pub(crate) const OPEN: &str = "OPEN";
/// A `FLUSH` that waits for everybody who had a table open when it began.
pub(crate) const FLUSH: &str = "FLUSH";
/// A `FLUSH` that may be for other tables, or that may have begun first.
pub(crate) const MAYBE_FLUSH: &str = "MAYBE FLUSH";

/// Whether a `FLUSH TABLES` keeps anybody from a table. MariaDB lets everybody go on with the old one.
pub(crate) fn waits_for_flushed_tables(flavor: Flavor) -> bool {
    flavor == Flavor::Mysql
}

/// Two of them are only on the same object if they are in the same list.
const KINDS: [&[&str]; 4] = [&MODES, &ELSEWHERE, &BACKUPS, &FLUSHES];

/// Which type of lock the server lists for a session that has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listed {
    /// MySQL from 8.0 on: the lock that it has now.
    Now,
    /// MySQL 5.7 and MariaDB: the one that it asked for first. A schema change makes its own lock stronger or weaker
    /// while it runs, and the list doesn't show that.
    AtFirst,
}

impl Listed {
    pub fn of(flavor: Flavor, version: &str) -> Self {
        let current = flavor == Flavor::Mysql && flavor.version_at_least(version, [8, 0, 0]);
        if current { Self::Now } else { Self::AtFirst }
    }

    /// What a lock that somebody has does to a request.
    pub fn held(self) -> Rules {
        Rules { stops: HELD, unclear: if self == Self::Now { UNSETTLED } else { CHANGED_SINCE } }
    }
}

/// What a request that waits as well does to a later one.
pub(crate) const QUEUED: Rules = Rules { stops: BEHIND, unclear: &[] };

/// For each lock, requests.
type Table = &'static [(&'static str, &'static [&'static str])];

/// The requests that have to wait while somebody has the lock. A session has SHARED_HIGH_PRIO only while it looks up a
/// table's definition. No trial could keep it long enough, so what waits for it is unknown.
const HELD: Table = &[
    ("SHARED", &["INTENTION_EXCLUSIVE", "EXCLUSIVE"]),
    ("SHARED_READ", &["SHARED_NO_READ_WRITE", "EXCLUSIVE"]),
    ("SHARED_WRITE", &["SHARED_READ_ONLY", "SHARED_NO_WRITE", "SHARED_NO_READ_WRITE", "EXCLUSIVE"]),
    ("SHARED_WRITE_LOW_PRIO", &["SHARED_READ_ONLY", "SHARED_NO_WRITE", "SHARED_NO_READ_WRITE", "EXCLUSIVE"]),
    ("SHARED_UPGRADABLE", &["SHARED_UPGRADABLE", "SHARED_NO_WRITE", "SHARED_NO_READ_WRITE", "EXCLUSIVE"]),
    ("SHARED_READ_ONLY", &["SHARED_WRITE", "SHARED_WRITE_LOW_PRIO", "SHARED_NO_READ_WRITE", "EXCLUSIVE"]),
    (
        "SHARED_NO_WRITE",
        &[
            "SHARED_WRITE",
            "SHARED_WRITE_LOW_PRIO",
            "SHARED_UPGRADABLE",
            "SHARED_NO_WRITE",
            "SHARED_NO_READ_WRITE",
            "EXCLUSIVE",
        ],
    ),
    (
        "SHARED_NO_READ_WRITE",
        &[
            "SHARED_READ",
            "SHARED_WRITE",
            "SHARED_WRITE_LOW_PRIO",
            "SHARED_UPGRADABLE",
            "SHARED_READ_ONLY",
            "SHARED_NO_WRITE",
            "SHARED_NO_READ_WRITE",
            "EXCLUSIVE",
        ],
    ),
    (
        "EXCLUSIVE",
        &[
            "SHARED",
            "SHARED_HIGH_PRIO",
            "SHARED_READ",
            "SHARED_WRITE",
            "SHARED_WRITE_LOW_PRIO",
            "SHARED_UPGRADABLE",
            "SHARED_READ_ONLY",
            "SHARED_NO_WRITE",
            "SHARED_NO_READ_WRITE",
            "EXCLUSIVE",
            "INTENTION_EXCLUSIVE",
        ],
    ),
    ("INTENTION_EXCLUSIVE", &["SHARED", "EXCLUSIVE"]),
    ("BACKUP_BLOCK_DDL", &["BACKUP_BLOCK_DDL"]),
    ("BACKUP_FTWRL1", &["BACKUP_TRANS_DML", "BACKUP_DDL", "BACKUP_COMMIT"]),
    ("BACKUP_TRANS_DML", &["BACKUP_FTWRL1"]),
    ("BACKUP_DDL", &["BACKUP_FTWRL1"]),
    (OPENED, &[OPEN, FLUSH]),
];

/// Requests for which no list says whether the lock is in the way.
const UNSETTLED: Table = &[(OPENED, &[MAYBE_FLUSH])];

/// Requests for which the lock that somebody asked for first doesn't settle it. A backup of MariaDB goes from stage to
/// stage, and its lock with it.
const CHANGED_SINCE: Table = &[
    (
        "SHARED_UPGRADABLE",
        &["SHARED", "SHARED_HIGH_PRIO", "SHARED_READ", "SHARED_WRITE", "SHARED_WRITE_LOW_PRIO", "SHARED_READ_ONLY"],
    ),
    ("SHARED_NO_WRITE", &["SHARED_WRITE", "SHARED_WRITE_LOW_PRIO"]),
    ("BACKUP_BLOCK_DDL", &["BACKUP_DDL", "BACKUP_COMMIT"]),
    ("BACKUP_DDL", &["BACKUP_BLOCK_DDL"]),
    (OPENED, &[MAYBE_FLUSH]),
];

/// The requests that have to stay behind one that waits, although the lock in front of both would let them through. If
/// that lock stops both of them, it's named for both, and nobody needs to know who came first.
const BEHIND: Table = &[
    ("SHARED", &["INTENTION_EXCLUSIVE"]),
    ("SHARED_HIGH_PRIO", &[]),
    ("SHARED_READ", &[]),
    ("SHARED_WRITE", &["SHARED_READ_ONLY"]),
    ("SHARED_WRITE_LOW_PRIO", &[]),
    ("SHARED_UPGRADABLE", &[]),
    ("SHARED_READ_ONLY", &["SHARED_WRITE_LOW_PRIO"]),
    ("SHARED_NO_WRITE", &["SHARED_WRITE", "SHARED_WRITE_LOW_PRIO"]),
    ("SHARED_NO_READ_WRITE", &["SHARED_READ", "SHARED_WRITE", "SHARED_WRITE_LOW_PRIO", "SHARED_READ_ONLY"]),
    (
        "EXCLUSIVE",
        &[
            "SHARED",
            "SHARED_READ",
            "SHARED_WRITE",
            "SHARED_WRITE_LOW_PRIO",
            "SHARED_UPGRADABLE",
            "SHARED_READ_ONLY",
            "SHARED_NO_WRITE",
            "SHARED_NO_READ_WRITE",
            "INTENTION_EXCLUSIVE",
        ],
    ),
    ("INTENTION_EXCLUSIVE", &[]),
    ("BACKUP_BLOCK_DDL", &["BACKUP_DDL"]),
    ("BACKUP_FTWRL1", &["BACKUP_TRANS_DML", "BACKUP_DDL"]),
    ("BACKUP_TRANS_DML", &[]),
    ("BACKUP_DDL", &[]),
    ("BACKUP_COMMIT", &[]),
    // If somebody ends the FLUSH, the others still wait for whoever has the table open.
    (OPEN, &[]),
    (FLUSH, &[]),
    (MAYBE_FLUSH, &[]),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    Waits,
    GoesOn,
    /// The type of the lock doesn't say, or nobody has tried it.
    Unclear,
}

#[derive(Clone, Copy)]
pub(crate) struct Rules {
    stops: Table,
    unclear: Table,
}

impl Rules {
    pub fn effect(self, lock: &str, request: &str) -> Effect {
        match requests(self.stops, lock) {
            Some(stopped) if KINDS.iter().any(|kind| kind.contains(&request)) => {
                if requests(self.unclear, lock).is_some_and(|unclear| unclear.contains(&request)) {
                    Effect::Unclear
                } else if stopped.contains(&request) {
                    Effect::Waits
                } else {
                    Effect::GoesOn
                }
            }
            _ => Effect::Unclear,
        }
    }

    /// A condition of a query: true unless the request goes on.
    pub fn may_stop(self, lock: &str, request: &str) -> String {
        let known: Vec<_> = self.stops.iter().map(|(lock, _)| *lock).collect();
        let requests: BTreeSet<_> = KINDS.iter().copied().flatten().copied().collect();
        let stopped = self.stops.iter().chain(self.unclear).filter(|(_, requests)| !requests.is_empty());
        let stopped: String = stopped
            .map(|(mode, requests)| format!(" OR {lock}='{mode}' AND {request} IN ({})", quoted(requests)))
            .collect();
        format!(
            "({request} NOT IN ({}) OR {lock} NOT IN ({}){stopped})",
            quoted(&Vec::from_iter(requests)),
            quoted(&known)
        )
    }
}

fn requests(table: Table, lock: &str) -> Option<&'static [&'static str]> {
    table.iter().find(|(known, _)| *known == lock).map(|(_, requests)| *requests)
}

fn quoted(modes: &[&str]) -> String {
    format!("'{}'", modes.join("','"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// The locks on a table, and all others.
    const TRIED: [(Listed, [&str; 2]); 6] = [
        (Listed::AtFirst, [include_str!("tried/mysql-5.7.txt"), include_str!("tried/server-mysql-5.7.txt")]),
        (Listed::Now, [include_str!("tried/mysql-8.0.txt"), include_str!("tried/server-mysql-8.0.txt")]),
        (Listed::Now, [include_str!("tried/mysql-8.4.txt"), include_str!("tried/server-mysql-8.4.txt")]),
        (Listed::AtFirst, [include_str!("tried/mariadb-10.6.txt"), include_str!("tried/server-mariadb-10.6.txt")]),
        (Listed::AtFirst, [include_str!("tried/mariadb-10.11.txt"), include_str!("tried/server-mariadb-10.11.txt")]),
        (Listed::AtFirst, [include_str!("tried/mariadb-11.8.txt"), include_str!("tried/server-mariadb-11.8.txt")]),
    ];

    /// What became of a request while another session had a lock, or waited for one.
    type Tried<'a> = BTreeMap<(&'a str, &'a str), Effect>;

    fn read(file: &str) -> (&str, Tried<'_>, Tried<'_>) {
        let (first, pairs) = file.split_once('\n').unwrap();
        let version = first.strip_prefix("# ").and_then(|line| line.split_once(',')).unwrap().0;
        let (mut held, mut queued) = (Tried::new(), Tried::new());
        for line in pairs.lines() {
            let [status, lock, request, outcome] = line.split(' ').collect::<Vec<_>>()[..] else { panic!("{line}") };
            let effect = match outcome {
                "waits" => Effect::Waits,
                "goes-on" => Effect::GoesOn,
                "depends" => Effect::Unclear,
                _ => panic!("{line}"),
            };
            let known = if status == "GRANTED" { &mut held } else { &mut queued };
            assert!(known.insert((lock, request), effect).is_none(), "{line}");
        }
        (version, held, queued)
    }

    #[test]
    fn every_rule_says_what_each_release_did() {
        for listed in [Listed::Now, Listed::AtFirst] {
            let mut all = Tried::new();
            for file in TRIED.iter().filter(|(shown, _)| *shown == listed).flat_map(|(_, files)| files) {
                let (version, mut held, queued) = read(file);
                let flavor = Flavor::of_version(version);
                assert_eq!(Listed::of(flavor, version), listed, "{version}");
                if !waits_for_flushed_tables(flavor) {
                    held.retain(|(lock, request), did| {
                        assert!(*lock != OPENED || *did == Effect::GoesOn, "{version}: {request}");
                        *lock != OPENED
                    });
                }
                for ((first, then), did) in queued {
                    assert_eq!(did, QUEUED.effect(first, then), "{version}: {first} waits, then {then}");
                }
                for ((lock, request), did) in held {
                    let rule = listed.held().effect(lock, request);
                    assert!(rule == did || rule == Effect::Unclear, "{version}: {lock}, then {request}: {did:?}");
                    all.entry((lock, request))
                        .and_modify(|all| {
                            if *all != did {
                                *all = Effect::Unclear
                            }
                        })
                        .or_insert(did);
                }
            }
            // Only MariaDB has the locks of a backup, and it lists what a session asked for first.
            let tried = |kind: &&&[&str]| **kind != FLUSHES && (listed == Listed::AtFirst || **kind != BACKUPS);
            for kind in KINDS.iter().filter(tried) {
                for lock in kind.iter().filter(|lock| requests(HELD, lock).is_some()) {
                    for request in *kind {
                        let rule = listed.held().effect(lock, request);
                        assert_eq!(all.get(&(*lock, *request)), Some(&rule), "{listed:?}: {lock}, then {request}");
                    }
                }
            }
        }
    }

    /// Whoever isn't said to wait behind another request goes on, or the same lock stops both.
    #[test]
    fn a_pair_of_waiting_requests_that_could_not_be_tried_has_the_same_holder_in_front() {
        let files = TRIED.iter().flat_map(|(_, files)| files);
        let queued: BTreeSet<_> = files.flat_map(|file| read(file).2.into_keys()).collect();
        for kind in KINDS {
            for (first, then) in kind.iter().flat_map(|first| kind.iter().map(|then| (*first, *then))) {
                if queued.contains(&(first, then)) {
                    continue;
                }
                assert_eq!(QUEUED.effect(first, then), Effect::GoesOn, "{first}, then {then}");
                for (holder, stopped) in HELD.iter().filter(|(holder, _)| kind.contains(holder)) {
                    let both = !stopped.contains(&first) || stopped.contains(&then);
                    assert!(both, "{holder} lets {then} through behind {first}");
                }
            }
        }
    }

    #[test]
    fn a_lock_that_nobody_tried_is_never_said_to_let_a_request_through() {
        let now = Listed::Now.held();
        for (lock, request) in
            [("SHARED_HIGH_PRIO", "EXCLUSIVE"), ("SHARED_NEW", "EXCLUSIVE"), ("SHARED_READ", "SHARED_NEW")]
        {
            assert_eq!(now.effect(lock, request), Effect::Unclear, "{lock}, then {request}");
        }
        let rules = Rules {
            stops: &[("SHARED_READ", &["EXCLUSIVE"]), ("SHARED", &[])],
            unclear: &[("SHARED_READ", &["SHARED_WRITE", "SHARED_NO_WRITE"])],
        };
        let known = BTreeSet::from_iter(KINDS.concat()).into_iter().collect::<Vec<_>>().join("','");
        assert_eq!(
            rules.may_stop("b", "p"),
            format!(
                "(p NOT IN ('{known}') OR b NOT IN ('SHARED_READ','SHARED') OR b='SHARED_READ' AND p IN ('EXCLUSIVE') \
                 OR b='SHARED_READ' AND p IN ('SHARED_WRITE','SHARED_NO_WRITE'))"
            )
        );
    }
}
