//! Which analysis of a revision its reader sees, when several versions of the rules analyzed it. The warehouse's reader
//! chooses in Rust, the views of ClickHouse in SQL and those of Azure Data Explorer in KQL. The tests of all three run
//! these cases, so they can't choose differently.

/// Stands for the rules that a reader regards as its own. Each test puts its own version there.
pub const CURRENT: &str = "current";

/// One stored analysis of one revision.
#[derive(Clone, Copy, Debug)]
pub struct Saved {
    pub revision: u64,
    pub rules: &'static str,
    /// On which day it was made. The same rules make the same analysis again when they repeat it.
    pub day: i64,
}

/// What a reader sees of a revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub revision: u64,
    pub rules: &'static str,
    pub day: i64,
    pub other_analyses: u64,
}

pub struct Case {
    pub name: &'static str,
    pub saved: &'static [Saved],
    /// One entry for each revision, the newest last. That one is the incident's present state.
    pub shown: &'static [Shown],
}

const fn saved(revision: u64, rules: &'static str, day: i64) -> Saved {
    Saved { revision, rules, day }
}
const fn shown(revision: u64, rules: &'static str, day: i64, other_analyses: u64) -> Shown {
    Shown { revision, rules, day, other_analyses }
}

pub const CASES: &[Case] = &[
    Case {
        name: "only an earlier version analyzed it",
        saved: &[saved(1, "older", 1)],
        shown: &[shown(1, "older", 1, 0)],
    },
    Case { name: "only the current rules", saved: &[saved(1, CURRENT, 1)], shown: &[shown(1, CURRENT, 1, 0)] },
    Case {
        name: "the current rules win, even if an earlier version was later",
        saved: &[saved(1, CURRENT, 1), saved(1, "older", 2)],
        shown: &[shown(1, CURRENT, 1, 1)],
    },
    Case {
        name: "of two earlier versions the newest analysis",
        saved: &[saved(1, "older", 2), saved(1, "oldest", 1)],
        shown: &[shown(1, "older", 2, 1)],
    },
    Case {
        name: "the newest analysis, not the greatest version",
        saved: &[saved(1, "older", 1), saved(1, "oldest", 2)],
        shown: &[shown(1, "oldest", 2, 1)],
    },
    Case {
        name: "an earlier version analyzed a newer revision",
        saved: &[saved(1, CURRENT, 1), saved(2, "older", 2)],
        shown: &[shown(1, CURRENT, 1, 0), shown(2, "older", 2, 0)],
    },
    Case {
        name: "the same analysis, delivered twice",
        saved: &[saved(1, CURRENT, 1), saved(1, CURRENT, 2)],
        shown: &[shown(1, CURRENT, 2, 0)],
    },
    Case {
        name: "an earlier version delivered its analysis twice",
        saved: &[saved(1, "older", 1), saved(1, CURRENT, 2), saved(1, "older", 3)],
        shown: &[shown(1, CURRENT, 2, 1)],
    },
];
