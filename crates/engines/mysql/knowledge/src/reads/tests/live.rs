//! A scan asks the reads whose rows a check looks at. The table has no such read yet, so the one of the trial is asked.
use super::*;
use crate::reads::{
    acquire::checked::{self, Answer, CheckedReads, one},
    native::session_memory::SessionMemory,
    session::{Scope, SessionHost, Target},
};
use culprit_model::{Error, ErrorCode, SourceState, StateSourceCoverage};
use culprit_protocol::SourceShutdown;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

const SOURCE: &Source = MysqlPreparedStatement::SOURCE;

/// A server that answers one session after the other.
#[derive(Default)]
struct Host {
    answers: Mutex<Vec<Vec<Result<Vec<Rec>>>>>,
    opened: Mutex<Vec<CollectionBudget>>,
}

impl SessionHost for Host {
    type Reader = Read;

    fn target(&self) -> Target<'_> {
        Target { host: "db.example.invalid", port: 1, database: Some("shop") }
    }
    fn owner(&self) -> culprit_model::Engine {
        culprit_model::Roster::new([&culprit_mysql_portable::PROFILE], &[&crate::ID])
            .unwrap()
            .require(&crate::ID)
            .unwrap()
    }
    fn flavor(&self) -> Flavor {
        Flavor::Mysql
    }
    fn version(&self) -> Option<&str> {
        None
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    fn application(self: &Arc<Self>, _: Scope) -> Read {
        panic!("such a read has a session of its own")
    }
    fn bounded(self: &Arc<Self>, budget: CollectionBudget) -> Read {
        self.opened.lock().unwrap().push(budget);
        Read::with(self.answers.lock().unwrap().remove(0))
    }
}

#[test]
fn a_scan_gets_the_rows_that_a_capture_has() {
    for recording in PreparedStatements::recordings() {
        let product = recording.server.flavor();
        let captured = asked::<PreparedStatements>(answers::<PreparedStatements>(&recording), 10).unwrap();
        let host = Arc::new(Host::default());
        host.answers.lock().unwrap().push(answers::<PreparedStatements>(&recording));
        let mut reads = CheckedReads::within(Duration::from_secs(4));
        let ask = |left| one::<PreparedStatements>(host.clone(), product, left);
        let (rows, coverage) = complete(reads.read(SOURCE, ask));
        assert_eq!(serde_json::to_value(rows.unwrap().rows).unwrap(), serde_json::to_value(captured.rows).unwrap());
        let [read] = coverage.outcomes().try_into().unwrap();
        assert_eq!((read.source.as_str(), read.state), (SOURCE.name, SourceState::Collected));
        // Its own limit for a statement is shorter than what is left, and its own limit for all of them is longer.
        let [budget] = host.opened.lock().unwrap().clone().try_into().unwrap();
        assert_eq!(budget.statement_timeout_ms, 2_000);
        assert!((3_000..=4_000).contains(&budget.total_timeout_ms), "{}", budget.total_timeout_ms);
    }
}

#[test]
fn a_product_without_such_rows_is_not_asked() {
    let host = Arc::new(Host::default());
    let left = CollectionBudget::default();
    let Answer { state, rows, .. } = complete(one::<SessionMemory>(host.clone(), Flavor::Mariadb, left)).unwrap();
    assert!(rows.is_none() && host.opened.lock().unwrap().is_empty());
    assert_eq!(state, StateSourceCoverage::not_applicable(SessionMemory::SAVED.source.into()));
}

/// What a scan says about each read that one after the other ends like this.
fn ended(time: Duration, codes: &[ErrorCode]) -> (usize, Vec<SourceState>) {
    let (mut reads, mut asked) = (CheckedReads::within(time), 0);
    let mut states = Vec::new();
    for code in codes {
        let ask = |_| {
            asked += 1;
            std::future::ready(Err::<Answer<()>, _>(Error::new(*code, "made up")))
        };
        let (rows, coverage) = complete(reads.read(SOURCE, ask));
        assert!(rows.is_none());
        states.extend(coverage.outcomes().iter().map(|read| read.state));
    }
    (asked, states)
}

/// A read that nobody asked isn't an empty one either.
#[test]
fn a_lost_server_and_the_end_of_the_time_end_the_reads_and_each_of_them_says_so() {
    use ErrorCode::{AuthFailed, ConnectionFailed, PermissionDenied, QueryFailed, Timeout};
    let unread = |count| vec![SourceState::Unavailable; count];
    assert_eq!(ended(checked::TIME, &[PermissionDenied, QueryFailed, Timeout]), (3, unread(3)));
    for lost in [ConnectionFailed, AuthFailed] {
        assert_eq!(ended(checked::TIME, &[QueryFailed, lost, QueryFailed]), (2, unread(3)));
    }
    assert_eq!(ended(Duration::ZERO, &[QueryFailed, QueryFailed]), (0, unread(2)));
}

/// The server has to confirm the end of a read, and that can take long.
#[test]
fn the_wait_for_the_end_of_a_read_counts() {
    let host = Arc::new(Host::default());
    let mut reads = CheckedReads::within(Duration::from_millis(20));
    let mut left = Vec::new();
    for _ in 0..2 {
        let ask = |budget: CollectionBudget| {
            left.push(budget.total_timeout_ms);
            std::thread::sleep(Duration::from_millis(30));
            one::<SessionMemory>(host.clone(), Flavor::Mariadb, budget)
        };
        complete(reads.read(SOURCE, ask));
    }
    assert!(matches!(left.as_slice(), [1..=20]), "the second one has no time left: {left:?}");
}

/// Its rows would be in the scan, and no check would look at them.
#[test]
fn rows_that_no_check_looks_at_have_no_place_in_a_scan() {
    let [recording, _] = PreparedStatements::recordings().try_into().unwrap();
    let rows = asked::<PreparedStatements>(answers::<PreparedStatements>(&recording), 10).unwrap();
    assert!(rows.observed::<PreparedStatements, (), (), ()>().is_err());
}
