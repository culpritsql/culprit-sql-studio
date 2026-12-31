//! What the notifier says of a trouble that a server and its databases show: from the polls through the incidents and the
//! rows of the warehouse to the messages.
use super::one_shortage::scripts;
use super::one_target::{
    QUIET_POLLS, SERVER, SHOP, about_the_trouble, shop, waits_for_a_lock, waits_for_memory, watching, whole_server,
    works_in,
};
use super::scripted_deadlock::{Party, ScriptedDeadlock};
use super::scripted_server::{Collector, ENTERPRISE, Row, Server, Wait, string, with_open_transaction};
use culprit_collector::clock;
use culprit_mssql::row::{NativeRow, Val};
use culprit_notify::{
    AlertBatchInput, AlertCategory, AlertEvaluationPolicy, AlertEvaluator, AlertTransition, DeduplicationState,
    IncidentAlertInput, SanitizedAlertEvent,
};
use std::collections::BTreeMap;

const DATABASES: [&str; 3] = ["mail", "shop", "stock"];
const FIRST_SESSION: i64 = 301;
/// The server shows the shortage later than all of them.
const AT_THE_SERVER: usize = QUIET_POLLS + 4;
const IT_ENDS: usize = AT_THE_SERVER + 6;
/// Memory can be short again within fifteen minutes, so only then a poll says that it's over.
const QUIET_AGAIN: usize = IT_ENDS + 20;

fn waits_of(index: usize) -> Wait {
    Wait { session: FIRST_SESSION + index as i64, ..waits_for_memory() }
}

/// These wait from the poll `first` until it ends.
fn shows(first: usize, waits: &[Wait]) -> Vec<Vec<Wait>> {
    let mut polls = vec![vec![]; first];
    polls.resize(IT_ENDS, waits.to_vec());
    polls.resize(IT_ENDS + 40, vec![]);
    polls
}

fn of_its_database(row: NativeRow) -> NativeRow {
    let session = row.columns().find_map(|(name, value)| match value {
        Val::Int(session) if name == "session_id" => Some(*session),
        _ => None,
    });
    let index = session.and_then(|session| usize::try_from(session - FIRST_SESSION).ok()).unwrap_or(0).min(2);
    works_in(&with_open_transaction(row), 8 + index as i64, DATABASES[index])
}

/// Each database sees the shortage from another poll on, and each is polled at a moment of its own.
fn a_short_server() -> Vec<Server> {
    let since = Some(clock::now());
    let database = |(index, name): (usize, &&str)| {
        let mut server = Server::new(name, shows(QUIET_POLLS + index, &[waits_of(index)]));
        (server.edition, server.scripts, server.as_polled) = (ENTERPRISE, scripts(), with_open_transaction);
        server.first_census = since;
        server
    };
    let mut servers: Vec<_> = DATABASES.iter().enumerate().map(database).collect();
    let all: Vec<_> = (0..DATABASES.len()).map(waits_of).collect();
    let mut whole = Server::new(SERVER, shows(AT_THE_SERVER, &all)).watched_as_the_server_of(&servers[0]);
    whole.as_polled = of_its_database;
    servers.push(whole);
    servers
}

/// The newest state of every incident, with the columns that the query for the notifier has.
fn newest(rows: &[Row]) -> Vec<IncidentAlertInput> {
    let revision = |row: &Row| string(row, "Revision").parse::<u64>().unwrap();
    let mut heads = BTreeMap::<&str, &Row>::new();
    for row in about_the_trouble(rows) {
        let head = heads.entry(string(row, "EpisodeId")).or_insert(row);
        if revision(row) > revision(head) {
            *head = row;
        }
    }
    let optional = |row: &Row, column: &str| row[column].as_str().map(str::to_owned);
    let input = |row: &&Row| {
        let cell = |column: &str| string(row, column).to_owned();
        let goes_on_in = optional(row, "GoesOnIn");
        let other = goes_on_in.as_deref().and_then(|id| heads.get(id));
        IncidentAlertInput {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            target_id: cell("TargetId"),
            original_scope_id: cell("OriginalScopeId"),
            original_source: cell("OriginalSource"),
            episode_id: cell("EpisodeId"),
            controller_version: row["ControllerVersion"].to_string().trim_matches('"').parse().unwrap(),
            revision: cell("Revision"),
            lifecycle: cell("Lifecycle"),
            first_recorded_observation: cell("NativeFirstSeenAt"),
            observed_until: cell("NativeLastSeenAt"),
            connection_alias: cell("ConnectionAlias"),
            database_name: optional(row, "DatabaseName"),
            environment: None,
            title: cell("Title"),
            victim_summary: String::new(),
            statement: None,
            developer_action: String::new(),
            verification: String::new(),
            goes_on_at: other.map(|other| string(other, "ConnectionAlias").to_owned()),
            goes_on_in,
            happened: row["Happened"].as_str().map(|happened| serde_json::from_str(happened).unwrap()),
        }
    };
    heads.values().map(input).collect()
}

/// The transitions of one connection, in the order in which somebody reads them.
fn said_of(events: &[SanitizedAlertEvent], connection: &str) -> Vec<AlertTransition> {
    events.iter().filter(|event| event.resource_alias == connection).map(|event| event.transition).collect()
}

/// What the notifier says after these polls, with everything that the collector has delivered until then.
async fn said_after(collector: &Collector, polls: usize, state: &mut DeduplicationState) -> Vec<SanitizedAlertEvent> {
    collector.polls(polls).await;
    collector.delivers_the_rest().await;
    let incidents = newest(&collector.delivered().await.incidents);
    let evaluated_at = clock::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let batch = AlertBatchInput { evaluated_at, incidents, ..Default::default() };
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    AlertEvaluator::new_in(AlertEvaluationPolicy::default(), roster).unwrap().evaluate(&batch, state).unwrap()
}

/// What each run of the notifier says. The first runs after so many polls, the next after so many.
async fn runs(servers: Vec<Server>, after: &[usize]) -> Vec<Vec<SanitizedAlertEvent>> {
    let collector = watching(servers).await;
    let (mut state, mut said) = (DeduplicationState::default(), vec![]);
    for polls in after {
        said.push(said_after(&collector, *polls, &mut state).await);
    }
    said
}

/// The requests that wait work in the database, so the lock is its trouble, and the server stays quiet about it. While they
/// wait, nobody says that it's over.
#[tokio::test(start_paused = true)]
async fn a_lock_that_a_database_and_its_server_show_is_told_once_and_resolved_once_when_it_is_over() {
    let wait = waits_for_a_lock();
    let mut shop = shop(QUIET_POLLS, &wait);
    let mut whole = whole_server(&shop, QUIET_POLLS, &wait);
    for server in [&mut shop, &mut whole] {
        server.waits.truncate(IT_ENDS);
        server.waits.resize(IT_ENDS + 40, vec![]);
    }
    let runs = runs(vec![shop, whole], &[AT_THE_SERVER, IT_ENDS - 1, IT_ENDS + 8]).await;
    let of_the_shop: Vec<_> = runs.iter().map(|events| said_of(events, SHOP)).collect();
    assert_eq!(of_the_shop, [vec![AlertTransition::Triggered], vec![], vec![AlertTransition::Resolved]], "{runs:#?}");
    assert_eq!(said_of(&runs.concat(), SERVER), [], "{runs:#?}");
}

#[tokio::test(start_paused = true)]
async fn a_shortage_of_a_server_is_resolved_once_and_not_in_each_of_its_databases() {
    let events = runs(a_short_server(), &[AT_THE_SERVER, IT_ENDS - 1, QUIET_AGAIN]).await.concat();
    for database in DATABASES {
        let said = said_of(&events, database);
        assert_eq!(said, [AlertTransition::Triggered, AlertTransition::GoesOn], "{database}: {events:#?}");
    }
    assert_eq!(said_of(&events, SERVER), [AlertTransition::Triggered, AlertTransition::Resolved], "{events:#?}");
    let taken = events.iter().find(|event| event.resource_alias == SERVER).unwrap();
    assert!(taken.summary.contains("goes on with what was reported on mail, shop and stock."), "{taken:?}");
    let goes_on = events.iter().find(|event| event.transition == AlertTransition::GoesOn).unwrap();
    assert!(goes_on.summary.contains("It goes on in the incident of server"), "{goes_on:?}");
}

/// Each deadlock is an incident of its own. Somebody hears of the first one between the same tables, and at once of another
/// one between other tables. The statements have another customer each time, and that changes nothing.
#[tokio::test(start_paused = true)]
async fn a_deadlock_that_comes_back_is_told_once_and_another_one_at_once() {
    let mut server = Server::new(SHOP, vec![]);
    server.deadlocks = Some(vec![]);
    let collector = watching(vec![server]).await;
    let party = |session, sql, row| Party { session, hash: "00000000000000D3", sql, sent: None, row };
    let deadlock = |(object, sql)| ScriptedDeadlock {
        at: clock::now() + chrono::TimeDelta::seconds(20),
        object,
        parties: vec![party(81, sql, "8194443284a0"), party(82, sql, "61a06abd401c")],
    };
    let anna = "UPDATE dbo.carts SET pages = 1 WHERE mail = 'anna@example.com'";
    let ben = "UPDATE dbo.carts SET pages = 1 WHERE mail = 'ben@example.com'";
    let (mut state, mut said) = (DeduplicationState::default(), vec![]);
    // What happens before each run of the notifier.
    for new in [
        vec![("dbo.carts", anna)],
        vec![("dbo.carts", ben)],
        vec![("dbo.carts", anna), ("dbo.stock_days", anna)],
        vec![("dbo.carts", ben)],
    ] {
        let polls = {
            let mut servers = collector.servers.lock().unwrap();
            let server = servers.get_mut(SHOP).unwrap();
            server.deadlocks.as_mut().unwrap().extend(new.into_iter().map(deadlock));
            server.censuses + 3
        };
        let events = said_after(&collector, polls, &mut state).await;
        assert!(!format!("{events:?} {state:?}").contains("example.com"), "{events:#?}");
        let is_told = |event: &SanitizedAlertEvent| {
            (event.category, event.transition) == (AlertCategory::Deadlock, AlertTransition::Happened)
        };
        assert!(events.iter().all(is_told), "{events:#?}");
        said.push(events.len());
    }
    assert_eq!(said, [1, 0, 1, 0], "{state:#?}");

    // All of them are incidents, and only the table tells one trouble from the other. A route can pick out deadlocks.
    let incidents = newest(&collector.delivered().await.incidents);
    let troubles: std::collections::BTreeSet<_> =
        incidents.iter().map(|incident| incident.happened.as_ref().unwrap().trouble.key.as_str()).collect();
    assert_eq!((incidents.len(), troubles.len()), (5, 2), "{incidents:#?}");
}
