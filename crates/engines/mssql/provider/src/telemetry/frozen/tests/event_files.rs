//! Several reads of one server through one provider, as a collector makes them. The played server says what each of them
//! asked its event files for.
use crate::MssqlProvider;
use crate::read::scripted::scan_provider;
use chrono::TimeDelta;
use culprit_model::coverage::UnreadLog;
use culprit_mssql_knowledge::{
    capture_recipes::DECLARED,
    event_files::played::{FileServer, Happened},
    instance,
    native_failures::{
        extended_events::ExtendedEventsFrame,
        reads::{NativeFailuresRequest, bounded_budget},
    },
    row::{Val, replace},
    sql_parameter::SqlParameter,
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::{Arc, Mutex};

/// A collector keeps one provider for a server and reads through it again and again.
struct Polls {
    server: Arc<Mutex<FileServer>>,
    provider: MssqlProvider,
}

fn provider(server: &Arc<Mutex<FileServer>>) -> MssqlProvider {
    let server = server.clone();
    let answers =
        move |sql: &str, parameters: &[SqlParameter], _: usize| (server.lock().unwrap().answer(sql, parameters), None);
    scan_provider("sql.fixture.invalid", 1433, Arc::new(answers)).unwrap()
}

impl Polls {
    fn new() -> Self {
        let mut server = FileServer::new("2020-01-01T06:00:00Z");
        for _ in 0..4 {
            fail(&mut server);
        }
        let server = Arc::new(Mutex::new(server));
        Self { provider: provider(&server), server }
    }

    fn change<T>(&self, change: impl FnOnce(&mut FileServer) -> T) -> T {
        change(&mut self.server.lock().unwrap())
    }

    async fn read(&self) -> ExtendedEventsFrame {
        self.change(|server| server.asked.clear());
        let identity = self.change(|server| server.identity.clone());
        let resource = instance::observation(&identity).unwrap().identity().unwrap().clone();
        let subject = CollectionSubject::Shared { resource };
        let budget = bounded_budget(&CollectionBudget::default());
        let read = DECLARED.iter().find(|read| read.id == "mssql.native-failures").unwrap();
        let mut capture = self.provider.open_frozen(read, NativeFailuresRequest, &subject, &budget, None).unwrap();
        capture.observe().await.unwrap()
    }

    /// Whether the last read asked the files only for what is new.
    fn went_on(&self) -> bool {
        self.change(|server| server.asked.iter().all(|asked| asked.after.is_some()))
    }
}

fn fail(server: &mut FileServer) {
    server.wait(TimeDelta::minutes(1));
    let at = server.now;
    server.write(vec![Happened::error(at, 701)]);
}

#[tokio::test]
async fn every_read_has_all_failures_and_asks_only_for_those_that_are_new() {
    let polls = Polls::new();
    for read in 0..4 {
        let frame = polls.read().await;
        assert_eq!((frame.observations.len(), frame.unread), (4 + read, None));
        assert_eq!(polls.went_on(), read > 0);
        let returned = polls.change(|server| server.asked.iter().map(|asked| asked.returned).sum::<usize>());
        assert_eq!(returned, if read == 0 { 4 } else { 1 }, "SQL Server waits once for each event that it returns");
        polls.change(fail);
    }
}

/// Another replica, or the same server after a restart, can have a file of the same name with other failures in it.
#[tokio::test]
async fn what_was_read_belongs_to_one_run_of_one_server() {
    let changes: [fn(&mut FileServer); 2] = [
        |server| server.started_at += 1,
        |server| {
            let name = [("server_name", Val::Text("other-machine\\NATIVE".into()))];
            server.identity = replace(&server.identity, &name);
        },
    ];
    for change in changes {
        let polls = Polls::new();
        for goes_on in [false, true] {
            polls.read().await;
            assert_eq!(polls.went_on(), goes_on);
        }
        polls.change(change);
        assert_eq!(polls.read().await.observations.len(), 4);
        assert!(!polls.went_on(), "the first read of another server");
        polls.read().await;
        assert!(polls.went_on());
        // A collector that starts again knows nothing.
        let restarted = Polls { provider: provider(&polls.server), server: polls.server.clone() };
        assert_eq!(restarted.read().await.observations.len(), 4);
        assert!(!restarted.went_on());
    }
}

/// The scheduled read says in its own words what it had no time for.
#[tokio::test]
async fn a_read_without_enough_time_says_that_newer_failures_can_be_missing() {
    let polls = Polls::new();
    polls.change(|server| {
        server.opening = std::time::Duration::from_secs(2);
    });
    let frame = polls.read().await;
    assert!(frame.observations.is_empty() && !frame.coverage().fully_observed());
    assert_eq!(frame.unread, Some(UnreadLog::Newest { after: None, before: None, not_by_time: false }));
}
