//! What a scan gets from a read whose rows a check looks at. No such read has to be in the table for that: this one takes the
//! place of the missing indexes, which a scan reads in its own way.
use super::super::*;
use crate::{
    catalog::reads::missing_indexes::MissingIndexes,
    probe::{Probe, tests::probe_of},
    query_store::reads::reader::Reader,
    scan::{
        ScanSessions,
        areas::checked_reads::{CheckedReads, one},
    },
    sources::MISSING_INDEXES,
    test_support::{
        played::{Session, opening_of},
        recorded::{HOST, Lacks, NAME, PORT, Recorded},
        saved::Fact,
    },
};
use culprit_check_kit::{evidence::requirements::Requirement, own_checks::OwnChecks};
use culprit_model::{CaptureIdentity, Result, SourceState};
use culprit_protocol::{CollectionBudget, saved_scan::ObservedFact};
use std::{
    pin::Pin,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
    time::Duration,
};

/// Opens a session for each read and counts them.
struct Server<'a> {
    recorded: &'a Recorded,
    lacks: Option<&'a Lacks>,
    opened: AtomicUsize,
    /// The most time that a read was given.
    given_ms: AtomicU32,
}

impl<'a> ScanSessions for Server<'a> {
    type Session = Session<'a>;
    fn open(&self, _: CollectionBudget) -> Session<'a> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        Session { lacks: self.lacks, ..Session::new(self.recorded) }
    }
    fn declared(&self, read: &CaptureRead, left: &CollectionBudget) -> Result<(Session<'a>, CollectionBudget)> {
        self.given_ms.fetch_max(left.total_timeout_ms.max(left.statement_timeout_ms), Ordering::Relaxed);
        let budget = opening_of(read.limit, self.recorded).budget;
        Ok((self.open(budget.clone()), budget))
    }
    fn endpoint(&self) -> (&str, u16) {
        (HOST, PORT)
    }
    fn observation_identity(&self) -> Result<CaptureIdentity> {
        unreachable!("no read of the table asks for it")
    }
    fn resource_history(&self) -> Session<'a> {
        unreachable!("no read of the table asks for it")
    }
    fn resource_counters(&self) -> Session<'a> {
        unreachable!("no read of the table asks for it")
    }
    fn operations(&self) -> Session<'a> {
        unreachable!("no read of the table asks for it")
    }
    fn query_store(&self) -> Reader<Session<'a>> {
        unreachable!("no read of the table asks for it")
    }
}

/// What a scan has after it asked twice, and how often it opened a session for that.
async fn scanned(
    recorded: &Recorded,
    lacks: Option<&Lacks>,
    probe: &Probe,
    time: Duration,
) -> (usize, SourceState, Option<String>, usize) {
    let server = Server { recorded, lacks, opened: AtomicUsize::new(0), given_ms: AtomicU32::new(0) };
    let mut reads = CheckedReads::within(time);
    for _ in 0..2 {
        let ask = |left| Some(Box::pin(one::<MissingIndexes>(&server, probe, left)) as Pin<Box<_>>);
        reads.read(&MISSING_INDEXES, MissingIndexes::RECIPE.editions, probe, ask).await;
    }
    assert!(
        u128::from(server.given_ms.into_inner()) <= time.as_millis(),
        "a read got more time than all have together"
    );
    let [outcome] = &reads.coverage.outcomes()[..] else { panic!("one source has one outcome") };
    let reason = outcome.reason.as_ref().map(ToString::to_string);
    (reads.rows.len(), outcome.state, reason, server.opened.into_inner())
}

const ENOUGH: Duration = Duration::from_secs(10);

/// A scan has other work too. For the rows of one read it asks which server and database this is and how busy it is, before
/// and after.
#[tokio::test]
async fn a_scan_sends_only_a_few_statements_for_a_read() {
    let read = MissingIndexes::NAME.recipe();
    let mut sent = Vec::new();
    for server in &Recorded::of(read) {
        let mut io = Session::new(server);
        let (_, rows) = ask::<MissingIndexes>(&mut io, opening_of(read.limit, server), NAME).await.unwrap();
        assert!(!rows.is_empty());
        sent.push((format!("{:?}", server.product), io.sent()));
    }
    assert!(sent.iter().all(|(_, statements)| *statements <= 12), "{sent:?}");
}

#[tokio::test]
async fn a_scan_gets_the_rows_of_the_read_or_says_why_not() {
    let read = MissingIndexes::NAME.recipe();
    for server in &Recorded::of(read) {
        let on = format!("{:?}", server.product);
        let probe = probe_of(server.product.edition(), None, true, true);
        let (rows, state, reason, opened) = scanned(server, None, &probe, ENOUGH).await;
        assert_eq!((state, reason, opened), (SourceState::Collected, None, 2), "{on}");
        assert!(rows >= 2, "{on}: each time all of its rows");

        // The connection leads to another database than the one of this scan.
        let elsewhere = Probe { database: "elsewhere".into(), ..probe.clone() };
        let (rows, state, _, opened) = scanned(server, None, &elsewhere, ENOUGH).await;
        assert_eq!((rows, state, opened), (0, SourceState::Unavailable, 1), "{on}: nobody asks it again");

        let lacks = server.rights(read);
        assert!(!lacks.is_empty(), "{on}");
        for lacks in &lacks {
            let (rows, state, reason, _) = scanned(server, Some(lacks), &probe, ENOUGH).await;
            assert_eq!((rows, state), (0, SourceState::Unavailable), "{on} without {lacks:?}");
            let named = reason.unwrap();
            assert!(named.contains(lacks.right.name()), "{on} without {lacks:?}: {named}");
        }
    }
}

#[tokio::test]
async fn a_scan_asks_no_read_that_its_server_cannot_answer_or_that_comes_too_late() {
    let server = &Recorded::of(MissingIndexes::NAME.recipe())[0];
    for (edition, time, expected) in
        [(6, ENOUGH, SourceState::NotApplicable), (3, Duration::ZERO, SourceState::Unavailable)]
    {
        let (rows, state, _, opened) = scanned(server, None, &probe_of(edition, None, true, true), time).await;
        assert_eq!((rows, state, opened), (0, expected, 0), "edition {edition}");
    }
}

/// The scan doesn't drop a row that it has no place for.
#[tokio::test]
async fn a_row_that_no_check_looks_at_is_an_error() {
    let read = MissingIndexes::NAME.recipe();
    let server = &Recorded::of(read)[0];
    let (_, rows) =
        ask::<MissingIndexes>(&mut Session::new(server), opening_of(read.limit, server), NAME).await.unwrap();
    for row in rows {
        let observed: Result<ObservedFact<Fact>> = row.observed();
        assert!(observed.is_err());
    }
}

#[test]
fn a_check_needs_each_read_whose_rows_it_looks_at() {
    for source in DeclaredRead::ALL.iter().filter_map(|read| Some(read.checked()?.source())) {
        let is_it = |needs: &Requirement<'_>| matches!(needs, Requirement::Source(name) if *name == source.name);
        let mut checks = Fact::CHECKS.iter().map(|own| own.declaration);
        assert!(
            checks.any(|check| check.requires.iter().any(is_it)),
            "no check names {} as what it needs",
            source.name
        );
    }
}
