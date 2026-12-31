//! A collector that watches a server and also one of its databases. Both polls show the same requests, and one trouble ends
//! up as one incident.
use super::one_shortage::scripts;
use super::product_read::answers;
use super::scripted_server::{
    Collector, Delivered, ENTERPRISE, LASTING_MS, Owner, Right, Row, Server, Wait, claims, string, text, with,
    with_open_transaction,
};
use super::shard::Samples;
use chrono::TimeDelta;
use culprit_collector::clock;
use culprit_mssql::row::{NativeRow, Val};
use culprit_protocol::derived_diagnosis::DerivedAnswerKind;
use std::collections::BTreeMap;

pub(super) const SHOP: &str = "shop";
/// The connection that watches the whole server.
pub(super) const SERVER: &str = "server";
/// By then each of the two has an answer of the other one. The polls come every minute.
pub(super) const QUIET_POLLS: usize = 2;
const LOCK: &str = "Lock-wait observation";
pub(super) const MEMORY: &str = "Request memory observation";
/// What a request has too when it waits for longer than five minutes.
const LONG: &str = "Long-running request observation";

pub(super) fn waits_for_a_lock() -> Wait {
    let (kind, page) = ("LCK_M_X", "KEY: 7:72057594047234048 (8194443284a0)");
    let ms = LASTING_MS - QUIET_POLLS as i64 * 60_000;
    Wait { session: 301, kind, page, ms, has_statement: true, owner: Owner::Login }
}

pub(super) fn waits_for_memory() -> Wait {
    Wait { kind: "RESOURCE_SEMAPHORE", page: "", owner: Owner::Nobody, ..waits_for_a_lock() }
}

/// So many polls find nobody who waits, and all later ones find this request.
fn after(quiet: usize, wait: &Wait) -> Vec<Vec<Wait>> {
    let mut polls = vec![vec![]; quiet];
    polls.resize(quiet + 40, vec![wait.clone()]);
    polls
}

pub(super) fn shop(quiet: usize, wait: &Wait) -> Server {
    let mut shop = Server::new(SHOP, after(quiet, wait));
    (shop.edition, shop.scripts, shop.as_polled) = (ENTERPRISE, scripts(), with_open_transaction);
    shop.first_census = Some(clock::now());
    shop
}

/// The server of `shop`. It shows the same requests, because all of them work in that database.
pub(super) fn whole_server(shop: &Server, quiet: usize, wait: &Wait) -> Server {
    let mut whole = Server::new(SERVER, after(quiet, wait)).watched_as_the_server_of(shop);
    whole.as_polled = in_the_shop;
    whole
}

fn in_the_shop(row: NativeRow) -> NativeRow {
    works_in(&with_open_transaction(row), 8, SHOP)
}

/// The same session in this database of a server. The connection that watches the server is in another one.
pub(super) fn works_in(row: &NativeRow, id: i64, database: &str) -> NativeRow {
    let names = ["session_database", "session_database_name"].map(|name| (name, text(database)));
    with(&with(row, &names), &[("session_database_id", Val::Int(id))])
}

/// Everything about the trouble of a test. That a request runs for long is another one, and only its database tells of it.
pub(super) fn about_the_trouble(rows: &[Row]) -> impl Iterator<Item = &Row> {
    rows.iter().filter(|row| {
        let is_long = kind_of(row) == LONG;
        assert!(!is_long || string(row, "ConnectionAlias") != SERVER, "{row:#?}");
        !is_long
    })
}

fn kind_of(row: &Row) -> &str {
    string(row, "Title").rsplit_once(" · revision ").unwrap().0
}

/// The kinds of all incidents by the connection that has them.
pub(super) fn opened(delivered: &Delivered) -> BTreeMap<&str, Vec<&str>> {
    let first = about_the_trouble(&delivered.incidents).filter(|row| string(row, "Revision") == "1");
    let mut opened = BTreeMap::<_, Vec<_>>::new();
    for row in first {
        opened.entry(string(row, "ConnectionAlias")).or_default().push(kind_of(row));
    }
    opened
}

/// The questions of these servers get no answer, and a server can be silent. Only the polls count here.
pub(super) async fn watching(servers: Vec<Server>) -> Collector {
    let mut collector = Collector::new(servers).await;
    collector.log = Samples::with_all_incomplete();
    collector
}

pub(super) async fn after_polls(servers: Vec<Server>, polls: usize) -> Collector {
    let collector = watching(servers).await;
    collector.polls(polls).await;
    collector.delivers_the_rest().await;
    collector
}

/// The incidents that somebody finds who looks at this connection.
async fn told(collector: &Collector, connection: &str) -> Vec<String> {
    let pages = collector.told_about(connection, 1).await;
    let incidents = answers(&pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
    incidents.map(|answer| answer.case_id.clone()).collect()
}

#[tokio::test(start_paused = true)]
async fn a_lock_that_both_polls_see_is_one_incident_of_its_database() {
    let wait = waits_for_a_lock();
    let shop = shop(QUIET_POLLS, &wait);
    let whole = whole_server(&shop, QUIET_POLLS, &wait);
    let delivered = after_polls(vec![shop, whole], QUIET_POLLS + 3).await.delivered().await;
    assert_eq!(opened(&delivered), [(SHOP, vec![LOCK])].into());
}

/// The shop is short of memory from its third poll on, and its server shows it only from this poll on.
fn short_of_memory(at_the_server: usize) -> Vec<Server> {
    let wait = waits_for_memory();
    let shop = shop(QUIET_POLLS, &wait);
    let whole = whole_server(&shop, at_the_server, &wait);
    vec![shop, whole]
}

/// The last state of each incident of this connection.
fn last_of<'a>(delivered: &'a Delivered, connection: &str) -> BTreeMap<&'a str, &'a Row> {
    let mut rows: Vec<_> =
        about_the_trouble(&delivered.incidents).filter(|row| string(row, "ConnectionAlias") == connection).collect();
    rows.sort_by_key(|row| string(row, "Revision").parse::<u64>().unwrap());
    rows.into_iter().map(|row| (string(row, "EpisodeId"), row)).collect()
}

/// The incident of the server is the only one that goes on. It names the database, and whoever looks at the database finds
/// it.
async fn is_at_the_server(collector: &Collector, delivered: &Delivered) {
    let at_the_server = last_of(delivered, SERVER);
    let [(id, row)] = at_the_server.iter().collect::<Vec<_>>()[..] else { panic!("{at_the_server:#?}") };
    assert_eq!((kind_of(row), string(row, "Lifecycle")), (MEMORY, "active"));
    assert!(string(row, "Participants").contains(SHOP), "{}", claims(row));
    assert!(told(collector, SHOP).await.iter().any(|case| case == id), "who looks at the database has to find it too");
}

#[tokio::test(start_paused = true)]
async fn a_database_opens_nothing_for_a_shortage_that_its_server_has() {
    let wait = waits_for_memory();
    let shop = shop(QUIET_POLLS + 3, &wait);
    let mut whole = whole_server(&shop, QUIET_POLLS, &wait);
    whole.first_census = shop.first_census;
    let collector = after_polls(vec![shop, whole], QUIET_POLLS + 20).await;
    let delivered = collector.delivered().await;
    assert_eq!(opened(&delivered), [(SERVER, vec![MEMORY])].into());
    is_at_the_server(&collector, &delivered).await;
}

/// The database doesn't wait for anybody. Once the server has its own incident, the first one says where it went, and none
/// of the many polls after that opens it again.
#[tokio::test(start_paused = true)]
async fn a_shortage_that_a_database_sees_first_goes_on_at_its_server() {
    let collector = after_polls(short_of_memory(QUIET_POLLS + 4), QUIET_POLLS + 30).await;
    let delivered = collector.delivered().await;
    assert_eq!(opened(&delivered), [(SERVER, vec![MEMORY]), (SHOP, vec![MEMORY])].into());
    is_at_the_server(&collector, &delivered).await;
    let of_the_shop = last_of(&delivered, SHOP);
    let ended = of_the_shop.values().next().unwrap();
    assert_eq!(string(ended, "Lifecycle"), "resolved");
    assert!(claims(ended).contains("The server's own incident, first seen at"), "{}", claims(ended));
}

/// Both polls come in the same minute, and nothing says which one is analysed first. In the end there's one all the same.
#[tokio::test(start_paused = true)]
async fn a_shortage_that_both_see_in_the_same_minute_ends_as_one_incident_of_the_server() {
    let collector = after_polls(short_of_memory(QUIET_POLLS), QUIET_POLLS + 20).await;
    let delivered = collector.delivered().await;
    is_at_the_server(&collector, &delivered).await;
    let of_the_shop = last_of(&delivered, SHOP);
    assert!(of_the_shop.len() <= 1, "{:?}", opened(&delivered));
    assert!(of_the_shop.values().all(|row| string(row, "Lifecycle") == "resolved"), "{of_the_shop:#?}");
}

/// Somebody who looks at a database during a shortage wants to see its locks more than anything else. So a shortage of the
/// server, or a doubt about it, holds nothing else back.
#[tokio::test(start_paused = true)]
async fn a_lock_opens_at_once_beside_a_shortage() {
    let mut servers = short_of_memory(QUIET_POLLS + 4);
    let locked = Wait { session: 302, ..waits_for_a_lock() };
    servers[0].waits[QUIET_POLLS..].iter_mut().for_each(|poll| poll.push(locked.clone()));
    let collector = after_polls(servers, QUIET_POLLS + 2).await;
    let delivered = collector.delivered().await;
    let mut at_the_shop = opened(&delivered).remove(SHOP).unwrap_or_default();
    at_the_shop.sort_unstable();
    assert_eq!(at_the_shop, [LOCK, MEMORY]);
}

/// Its polls are complete, so nothing says that they miss anything. The second time, the trouble is over before the server
/// looks again, and the incident has to be there all the same.
#[tokio::test(start_paused = true)]
async fn a_database_keeps_a_shortage_that_its_server_answers_without() {
    for polls in [6, 1] {
        let delivered = after_polls(only_the_shop_shows_it(polls), QUIET_POLLS + 6).await.delivered().await;
        assert_eq!(opened(&delivered), [(SHOP, vec![MEMORY])].into(), "{polls} polls show it");
        let of_the_shop = last_of(&delivered, SHOP);
        let said = claims(of_the_shop.values().next().unwrap());
        assert!(!said.contains("own incident"), "nobody else has one: {said}");
    }
}

/// The shop has too little memory, and its server shows none of it.
pub(super) fn only_the_shop_shows_it(polls: usize) -> Vec<Server> {
    let mut shop = shop(QUIET_POLLS, &waits_for_memory());
    shop.waits.truncate(QUIET_POLLS + polls);
    shop.waits.resize(QUIET_POLLS + 40, vec![]);
    let whole = Server::new(SERVER, vec![vec![]; QUIET_POLLS + 40]).watched_as_the_server_of(&shop);
    vec![shop, whole]
}

/// In a pool, a login may see nothing of the server. Its polls answer, and say that they don't show everything.
#[tokio::test(start_paused = true)]
async fn a_database_keeps_a_shortage_that_the_login_of_its_server_cannot_see() {
    let mut servers = only_the_shop_shows_it(6);
    servers[1].lacks = Some(Right::SeeTasks);
    let delivered = after_polls(servers, QUIET_POLLS + 4).await.delivered().await;
    assert_eq!(opened(&delivered), [(SHOP, vec![MEMORY])].into());
}

/// The server falls silent before the database shows its trouble, so nobody else can tell of it.
#[tokio::test(start_paused = true)]
async fn a_database_has_a_shortage_at_once_if_its_server_stopped_answering() {
    let mut servers = only_the_shop_shows_it(8);
    let answers_until = clock::now() + TimeDelta::seconds(60 * QUIET_POLLS as i64 - 30);
    servers[1].away = Some((answers_until, answers_until + TimeDelta::days(1)));
    let collector = watching(servers).await;
    collector.polls_of(SHOP, 2 * QUIET_POLLS + 2).await;
    assert!(collector.servers.lock().unwrap()[SERVER].censuses <= QUIET_POLLS);
    collector.delivers_the_rest().await;
    assert_eq!(opened(&collector.delivered().await), [(SHOP, vec![MEMORY])].into());
}

/// The server sees the trouble of a database that nobody can reach. Once somebody can, the incident stays where it is.
#[tokio::test(start_paused = true)]
async fn a_database_that_answers_again_opens_no_second_incident_for_what_its_server_has_open() {
    let wait = waits_for_a_lock();
    let mut shop = shop(0, &wait);
    let began = clock::now();
    shop.away = Some((began, began + TimeDelta::seconds(60 * (QUIET_POLLS as i64 + 3))));
    let whole = whole_server(&shop, QUIET_POLLS, &wait);
    let collector = watching(vec![shop, whole]).await;
    collector.polls_of(SHOP, 4).await;
    collector.delivers_the_rest().await;
    {
        let servers = collector.servers.lock().unwrap();
        let (first, shows_it) = (servers[SHOP].polled_at[0], servers[SERVER].polled_at[QUIET_POLLS + 1]);
        assert!(shows_it < first, "two polls of the server show it before anybody reaches the shop");
    }
    assert_eq!(opened(&collector.delivered().await), [(SERVER, vec![LOCK])].into());
}

/// Their databases have the same name, and so do the requests that wait. Only the servers say that they are two.
#[tokio::test(start_paused = true)]
async fn the_same_trouble_on_two_servers_is_two_incidents() {
    let wait = waits_for_a_lock();
    let shop = shop(QUIET_POLLS, &wait);
    let other = whole_server(&shop, QUIET_POLLS, &wait).on_machine("another_host");
    let delivered = after_polls(vec![shop, other], QUIET_POLLS + 3).await.delivered().await;
    assert_eq!(opened(&delivered), [(SHOP, vec![LOCK]), (SERVER, vec![LOCK])].into());
}
