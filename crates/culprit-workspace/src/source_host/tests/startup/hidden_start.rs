//! Databases whose server hides when it was started. In elastic pools and at the Basic, S0 and S1 service objectives only
//! a server role shows it. What happens to the sessions is told there like anywhere else, and whatever needs the start
//! says which right is missing.

use super::investigation_case::{GENERAL, after_the_counters_of_requests, general};
use super::long_chain::{self, caller};
use super::scripted_server::{Collector, Delivered, Owner, Row, RunsOn, SLOW_MS, Script, Server, Wait, parsed, string};
use super::shard::{self, Accepted, RefusedQuestion};
use super::short_waits::{OVER_THE_LIMIT_MS, PAGES, QUIET_POLLS};
use super::*;
use chrono::TimeDelta;
use culprit_collector::clock;
use culprit_protocol::CollectionStatus;
use serde_json::Value;
use std::{collections::BTreeMap, sync::Mutex};

const ROLE: &str = "##MS_ServerStateReader##";
/// Each with a name for its database.
const TIERS: [(&str, &str); 4] =
    [("hyperscale-pool", "Hyperscale"), ("pool", "GeneralPurpose"), ("basic", "Basic"), ("s0", "Standard")];
const SHOWN: &str = "shown";
const HIDDEN: &str = "hidden";
const LONG: i64 = 61;
/// So many polls see the three troubles.
const TROUBLED_POLLS: usize = 4;

fn database(tier: &str, start: &str) -> String {
    format!("{tier}-{start}")
}

/// In each poll one page that another session waits for, one request that runs for long and one that waits for a lock.
fn troubles() -> Vec<Vec<Wait>> {
    let long = Wait { session: LONG, kind: "OLEDB", page: "", ms: SLOW_MS, has_statement: true, owner: Owner::Nobody };
    let of_poll = |poll: i64| {
        let page = Wait {
            session: 101 + poll,
            kind: "PAGELATCH_EX",
            page: PAGES[0],
            // Nobody waits for longer than from one poll to the next.
            ms: OVER_THE_LIMIT_MS - 60_000 * poll,
            has_statement: true,
            owner: Owner::Login,
        };
        vec![page, long.clone(), caller(0)]
    };
    (0..TROUBLED_POLLS as i64).map(of_poll).collect()
}

fn server(name: &str, tier: &'static str, shows_its_start: bool, stays_connected: bool) -> Server {
    let mut server = Server::new(name, troubles());
    let started = server.since - TimeDelta::hours(1);
    let connected = stays_connected.then_some(server.since).into_iter().collect();
    server.runs_on = Some(RunsOn { tier, shows_its_start, shows_the_rest: false, started, connected, restarts: None });
    server.as_polled = long_chain::as_polled;
    let asks = |before: &str, sql: &str| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before);
    server.scripts = long_chain::scripts();
    server.scripts.push(Script { recipe: GENERAL, asks, answers: general });
    server
}

/// Two databases for each tier, with the same troubles at the same time. Only one of them says when it was started.
async fn collector(stays_connected: bool) -> Collector {
    let servers = TIERS.iter().flat_map(|(name, tier)| {
        [(SHOWN, true), (HIDDEN, false)]
            .map(|(start, shows)| server(&database(name, start), tier, shows, stays_connected))
    });
    let collector = Collector::new(servers.collect()).await;
    // A question that needs the start is refused with the name of the right.
    *collector.log.missing_rights.lock().unwrap() = Some(vec![]);
    collector
}

/// Every revision of each incident of a database.
fn incidents<'a>(delivered: &'a Delivered, database: &str) -> BTreeMap<&'a str, Vec<&'a Row>> {
    let mut incidents = BTreeMap::<_, Vec<_>>::new();
    for row in delivered.incidents.iter().filter(|row| string(row, "ConnectionAlias") == database) {
        incidents.entry(string(row, "EpisodeId")).or_default().push(row);
    }
    let number = |row: &&Row| string(row, "Revision").parse::<u32>().unwrap();
    incidents.values_mut().for_each(|revisions| revisions.sort_by_key(number));
    incidents
}

/// What it is about, how it ended, and the sessions in it. A server that shows its start answers more questions about an
/// incident, and with each answer it gets another revision. So the number in the title doesn't count.
fn summary(revisions: &[&Row]) -> (String, String, Vec<String>) {
    let last = revisions.last().unwrap();
    let (title, _) = string(last, "Title").rsplit_once(" · revision ").unwrap();
    let participants = parsed(last, "Participants");
    let mut sessions: Vec<_> =
        participants.as_array().unwrap().iter().map(|one| one["id"].as_str().unwrap_or("?").to_owned()).collect();
    sessions.sort_unstable();
    (title.into(), string(last, "Lifecycle").into(), sessions)
}

fn summaries(delivered: &Delivered, database: &str) -> Vec<(String, String, Vec<String>)> {
    let mut all: Vec<_> = incidents(delivered, database).values().map(|revisions| summary(revisions)).collect();
    all.sort_unstable();
    all
}

/// The waits are over after some quiet minutes. A request that ran for long only after an hour without another one.
fn have_ended(summaries: &[(String, String, Vec<String>)]) -> bool {
    let long = LONG.to_string();
    summaries.iter().all(|(_, lifecycle, sessions)| {
        let ends = if sessions.contains(&long) { "active" } else { "resolved" };
        lifecycle == ends
    })
}

/// Everything that a person can read about an incident at its end.
fn told(revisions: &[&Row]) -> String {
    Value::Object((*revisions.last().unwrap()).clone()).to_string()
}

fn is_about_a_page(revisions: &[&Row]) -> bool {
    string(revisions[0], "Title").starts_with("Page-wait")
}

/// What a person reads about a question that needs the start, in the log of the collector and in the incident.
const REFUSED: &str = "The login doesn't have the right ##MS_ServerStateReader##, which this read needs.";
const SAYS_THAT_IT_IS_OPEN: &str = "Nobody knows whether the server was restarted";

#[tokio::test(start_paused = true)]
async fn the_incidents_of_the_sessions_are_the_same_where_the_server_hides_its_start() {
    let collector = collector(true).await;
    collector.polls(TROUBLED_POLLS + QUIET_POLLS + 2).await;
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    for (name, _) in TIERS {
        let [shown, hidden] = [SHOWN, HIDDEN].map(|start| summaries(&delivered, &database(name, start)));
        assert_eq!(shown.len(), 3, "{name}: {shown:#?}");
        assert_eq!(shown, hidden, "{name}");
        assert!(have_ended(&shown), "{shown:#?}");
        for revisions in incidents(&delivered, &database(name, HIDDEN)).values() {
            assert!(!told(revisions).contains(SAYS_THAT_IT_IS_OPEN), "the connection is still the same one");
        }
    }
    let refused = collector.log.missing_rights.lock().unwrap().clone().unwrap();
    assert!(refused.iter().any(|one| one.recipe == "mssql.blocking"), "{refused:#?}");
    for RefusedQuestion { recipe, says, known } in &refused {
        assert_eq!(says, REFUSED, "{recipe}");
        // Every engine asks who blocks whom, and the incident shows what the polls saw of it.
        assert!(known.is_some() || recipe == "mssql.blocking", "{recipe} doesn't say what is known without it");
    }
    for (name, _) in TIERS {
        for (start, is_told) in [(SHOWN, false), (HIDDEN, true)] {
            let waits = caller(0).session.to_string();
            let incidents = incidents(&delivered, &database(name, start));
            let lock = incidents.values().find(|revisions| summary(revisions).2.contains(&waits)).unwrap();
            assert_eq!(told(lock).contains(REFUSED), is_told, "{name}-{start}: {}", told(lock));
        }
    }
    let log = collector.told.lock().unwrap().clone();
    assert!(log.contains("\"hidden_start\"") && !log.contains("\"untracked_sessions\":{"), "{log}");
}

/// The primary of a tier without replica IDs can be another server by now, and then its sessions are older than its role.
#[tokio::test(start_paused = true)]
async fn an_incident_says_what_is_open_if_nothing_proves_that_the_server_ran_through() {
    let collector = collector(false).await;
    collector.polls(TROUBLED_POLLS + QUIET_POLLS + 2).await;
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    for (name, tier) in TIERS {
        let [shown, hidden] = [SHOWN, HIDDEN].map(|start| summaries(&delivered, &database(name, start)));
        assert_eq!((shown.len(), &shown), (3, &hidden), "{name}");
        for revisions in incidents(&delivered, &database(name, SHOWN)).values() {
            assert!(!told(revisions).contains(SAYS_THAT_IT_IS_OPEN), "{name}");
        }
        for revisions in incidents(&delivered, &database(name, HIDDEN)).values() {
            let is_open = is_about_a_page(revisions) && tier != "Hyperscale";
            let told = told(revisions);
            assert_eq!(told.contains(SAYS_THAT_IT_IS_OPEN), is_open, "{name}: {told}");
            assert!(!is_open || told.contains(ROLE), "{told}");
        }
    }
}

/// The server starts again between two polls, and the same three troubles are there with new sessions.
#[tokio::test(start_paused = true)]
async fn after_a_restart_only_the_page_goes_on_and_it_says_that_nobody_knows() {
    let collector = collector(true).await;
    collector.polls(2).await;
    // The last poll was 20 seconds before the restart.
    tokio::time::sleep(Duration::from_secs(40)).await;
    let now = clock::now();
    for server in collector.servers.lock().unwrap().values_mut() {
        let runs_on = server.runs_on.as_mut().unwrap();
        (runs_on.started, runs_on.connected) = (now - TimeDelta::seconds(20), vec![now - TimeDelta::seconds(5)]);
        server.since = now - TimeDelta::seconds(10);
        (server.waits, server.censuses, server.first_census) = (troubles(), 0, None);
        for wait in server.waits.iter_mut().flatten() {
            wait.ms = wait.ms.min(5_000);
        }
    }
    collector.polls(TROUBLED_POLLS + QUIET_POLLS + 2).await;
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    for (name, _) in TIERS {
        let [shown, hidden] = [SHOWN, HIDDEN].map(|start| incidents(&delivered, &database(name, start)).into_values());
        let [(of_shown, shown), (of_hidden, hidden)]: [(Vec<_>, Vec<_>); 2] =
            [shown, hidden].map(|incidents| incidents.partition(|revisions| is_about_a_page(revisions)));
        let ends = |incidents: &[Vec<&Row>]| {
            let mut ends: Vec<_> = incidents.iter().map(|revisions| summary(revisions)).collect();
            ends.sort_unstable();
            ends
        };
        let [shown, hidden] = [ends(&shown), ends(&hidden)];
        assert!(shown.iter().all(|(_, lifecycle, _)| lifecycle == "resolved"), "{name}: {shown:#?}");
        // Only the start proves that the long request can't come back. Without it, that takes an hour as anywhere else.
        assert!(have_ended(&hidden), "{name}: {hidden:#?}");
        let named = |ends: Vec<(String, String, Vec<String>)>| -> Vec<_> {
            ends.into_iter().map(|(title, _, sessions)| (title, sessions)).collect()
        };
        assert_eq!(named(shown), named(hidden), "{name}: a session has a key of its own");
        assert_eq!((of_shown.len(), of_hidden.len()), (2, 1), "{name}");
        let told = told(&of_hidden[0]);
        assert!(told.contains(SAYS_THAT_IT_IS_OPEN) && told.contains(ROLE), "{name}: {told}");
    }
}

/// Somebody grants the role to the login, or takes it away again, while the incidents are open.
#[tokio::test(start_paused = true)]
async fn an_incident_keeps_its_id_when_the_right_comes_or_goes() {
    let collector = collector(true).await;
    collector.polls(2).await;
    let before = collector.delivered().await;
    for server in collector.servers.lock().unwrap().values_mut() {
        let runs_on = server.runs_on.as_mut().unwrap();
        runs_on.shows_its_start = !runs_on.shows_its_start;
    }
    collector.polls(TROUBLED_POLLS + QUIET_POLLS + 2).await;
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    for (name, _) in TIERS {
        for start in [SHOWN, HIDDEN] {
            let database = database(name, start);
            let ids = |delivered: &Delivered| {
                incidents(delivered, &database).into_keys().map(str::to_owned).collect::<Vec<_>>()
            };
            assert_eq!(ids(&before).len(), 3, "{database}");
            assert_eq!(ids(&before), ids(&delivered), "{database}");
            let summaries = summaries(&delivered, &database);
            assert!(have_ended(&summaries), "{database}: {summaries:#?}");
        }
    }
}

/// What the reads of each database say when the server refuses them.
#[derive(Default)]
struct Refused(Mutex<BTreeMap<String, Vec<String>>>);

impl ServiceReporter for Refused {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        assert!(!matches!(event.status, CollectionStatus::Complete), "nothing can be read here: {event:?}");
        let refusal = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.refusal.as_ref());
        let said = refusal.map_or_else(|| format!("{event:?}"), |refusal| refusal.message().render());
        self.0.lock().unwrap().entry(event.connection.clone()).or_default().push(said);
        Ok(())
    }
    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Refused {
    fn accepted(&self, database: &str) -> usize {
        self.0.lock().unwrap().get(database).map_or(0, Vec::len)
    }
}

/// Every read asks one view first which database answers. Microsoft's page says that a pool shows it only to the role, and
/// a real pool showed it without. If one does refuse it, nothing is collected, and the collector says why.
#[tokio::test(start_paused = true)]
async fn a_server_that_refuses_the_first_view_is_told_with_the_view_the_right_and_what_stays_unread() {
    let mut server = server(HIDDEN, "GeneralPurpose", false, true);
    server.refuses = Some("sys.dm_user_db_resource_governance");
    let (collector, log) = (Collector::new(vec![server]).await, Refused::default());
    shard::during(&collector.runtime, &collector.config, &log, async {
        while log.accepted(HIDDEN) == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    for said in &log.0.lock().unwrap()[HIDDEN] {
        for part in ["sys.dm_user_db_resource_governance", "VIEW DATABASE STATE", ROLE, "nothing can be collected here"]
        {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}
