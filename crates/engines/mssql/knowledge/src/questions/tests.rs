use super::QUESTIONS;
use crate::{
    capture_recipes::{CaptureRead, DECLARED, Selects},
    diagnostic_signal::MssqlDiagnosticSignal,
};
use culprit_protocol::recipes::{Asks, RecipeSubject, SharedTrigger};
use std::collections::BTreeSet;

/// What the poll of the requests shows on every engine. The other shared kinds come from a log or from an hour of a
/// statement.
const SHOWN_BY_A_POLL: [SharedTrigger; 3] =
    [SharedTrigger::LockWait, SharedTrigger::LongRequest, SharedTrigger::ClientWait];

/// The reads that can't look where one of the polls looks, and why.
const LOOKS_ELSEWHERE: &[(&str, &str)] = &[
    (
        "mssql.focused-page-wait",
        "mssql.focused-shared-tempdb-page-wait asks the same about a request of a whole server.",
    ),
    ("mssql.focused-shared-tempdb-page-wait", "mssql.focused-page-wait asks the same about a page of the database."),
    ("mssql.focused-compiler-admission", "mssql.focused-shared-compiler-admission asks the same about a whole server."),
    (
        "mssql.focused-shared-compiler-admission",
        "mssql.focused-compiler-admission asks the same as part of the database.",
    ),
    ("mssql.focused-page-wait-writers", "The names of the tables are in the catalog of their database."),
    ("mssql.query-compilation", "Query Store of a database has the statements of that database only."),
    ("mssql.hyperscale-log-components", "Hyperscale has no instance of its own that a poll could look at."),
];

fn read(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("{id} isn't in the table"))
}

/// A poll looks at one database or at the whole server, and the same incidents open from both. So the questions of each
/// kind have to look in the same place, or nobody would explain the incident there.
#[test]
fn an_incident_is_explained_wherever_a_poll_can_see_it() {
    let polls = DECLARED.iter().filter(|read| read.selects == Selects::Activity);
    let polled: Vec<_> = polls.flat_map(|poll| poll.subjects).collect();
    assert!(polled.contains(&&RecipeSubject::Database) && polled.len() > 1, "{polled:?}");
    let shared = SHOWN_BY_A_POLL.map(|trigger| (format!("{trigger:?}"), (QUESTIONS.shared)(trigger).asks));
    let own = MssqlDiagnosticSignal::CASES.iter().map(|(name, case)| ((*name).to_owned(), case.asks));
    let (mut unexplained, mut elsewhere) = (BTreeSet::new(), BTreeSet::new());
    for (kind, asks) in shared.into_iter().chain(own) {
        assert!(matches!(asks, Asks::Reads(_)), "{kind} asks nothing");
        for subject in &polled {
            let (there, not_there): (Vec<&str>, Vec<&str>) =
                asks.reads().iter().copied().partition(|id| read(id).subjects.contains(subject));
            if there.is_empty() {
                unexplained.insert(format!("{kind} of a {subject:?}"));
            }
            elsewhere.extend(not_there);
        }
    }
    assert!(unexplained.is_empty(), "let one of the reads look at a server: {unexplained:?}");
    let listed: BTreeSet<_> = LOOKS_ELSEWHERE.iter().map(|(read, _)| *read).collect();
    assert_eq!(elsewhere, listed, "let the read look there too, or list it with the reason");
}
