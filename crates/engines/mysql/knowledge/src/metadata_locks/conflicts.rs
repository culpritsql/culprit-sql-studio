//! Which lock on a table makes another session wait. The rules come from trials on real servers:
//! `dev/mysql/table-lock-trials.py` writes down what a release did in `tried/`, and the tests below compare every rule
//! with every release. For a type that isn't among them the answer is that nobody knows.
//! What the locks are for: <https://dev.mysql.com/doc/refman/8.4/en/metadata-locking.html>
use crate::reads::Flavor;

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
        Rules { stops: HELD, unclear: if self == Self::Now { &[] } else { CHANGED_SINCE } }
    }
}

/// What a request that waits as well does to a later one.
pub(crate) const QUEUED: Rules = Rules { stops: BEHIND, unclear: &[] };

/// For each lock, requests.
type Table = &'static [(&'static str, &'static [&'static str])];

/// The requests that have to wait while somebody has the lock. A session has SHARED_HIGH_PRIO only while it looks up a
/// table's definition. No trial could keep it long enough, so what waits for it is unknown.
const HELD: Table = &[
    ("SHARED", &["EXCLUSIVE"]),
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
    ("EXCLUSIVE", &MODES),
];

/// Requests for which the lock that somebody asked for first doesn't settle it.
const CHANGED_SINCE: Table = &[
    (
        "SHARED_UPGRADABLE",
        &["SHARED", "SHARED_HIGH_PRIO", "SHARED_READ", "SHARED_WRITE", "SHARED_WRITE_LOW_PRIO", "SHARED_READ_ONLY"],
    ),
    ("SHARED_NO_WRITE", &["SHARED_WRITE", "SHARED_WRITE_LOW_PRIO"]),
];

/// The requests that have to stay behind one that waits, although the lock in front of both would let them through. If
/// that lock stops both of them, it's named for both, and nobody needs to know who came first.
const BEHIND: Table = &[
    ("SHARED", &[]),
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
        ],
    ),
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
            Some(stopped) if MODES.contains(&request) => {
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
        let stopped = self.stops.iter().chain(self.unclear).filter(|(_, requests)| !requests.is_empty());
        let stopped: String = stopped
            .map(|(mode, requests)| format!(" OR {lock}='{mode}' AND {request} IN ({})", quoted(requests)))
            .collect();
        format!("({request} NOT IN ({}) OR {lock} NOT IN ({}){stopped})", quoted(&MODES), quoted(&known))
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

    const TRIED: [(Listed, &str); 6] = [
        (Listed::AtFirst, include_str!("tried/mysql-5.7.txt")),
        (Listed::Now, include_str!("tried/mysql-8.0.txt")),
        (Listed::Now, include_str!("tried/mysql-8.4.txt")),
        (Listed::AtFirst, include_str!("tried/mariadb-10.6.txt")),
        (Listed::AtFirst, include_str!("tried/mariadb-10.11.txt")),
        (Listed::AtFirst, include_str!("tried/mariadb-11.8.txt")),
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
            for (_, file) in TRIED.iter().filter(|(shown, _)| *shown == listed) {
                let (version, held, queued) = read(file);
                assert_eq!(Listed::of(Flavor::of_version(version), version), listed, "{version}");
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
            for (lock, _) in HELD {
                for request in MODES {
                    let rule = listed.held().effect(lock, request);
                    assert_eq!(all.get(&(*lock, request)), Some(&rule), "{listed:?}: {lock}, then {request}");
                }
            }
        }
    }

    /// Whoever isn't said to wait behind another request goes on, or the same lock stops both.
    #[test]
    fn a_pair_of_waiting_requests_that_could_not_be_tried_has_the_same_holder_in_front() {
        let queued: BTreeSet<_> = TRIED.iter().flat_map(|(_, file)| read(file).2.into_keys()).collect();
        for first in MODES {
            for then in MODES.into_iter().filter(|then| !queued.contains(&(first, *then))) {
                assert_eq!(QUEUED.effect(first, then), Effect::GoesOn, "{first}, then {then}");
                for (holder, stopped) in HELD {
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
        let known = MODES.join("','");
        assert_eq!(
            rules.may_stop("b", "p"),
            format!(
                "(p NOT IN ('{known}') OR b NOT IN ('SHARED_READ','SHARED') OR b='SHARED_READ' AND p IN ('EXCLUSIVE') \
                 OR b='SHARED_READ' AND p IN ('SHARED_WRITE','SHARED_NO_WRITE'))"
            )
        );
    }
}
