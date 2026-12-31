//! What the list of all databases says of one that is in trouble. Whoever looks at many databases sees nothing else.

use super::one_shortage::scripts;
use super::one_target::{
    MEMORY, QUIET_POLLS, SERVER, SHOP, only_the_shop_shows_it, shop, waits_for_memory, watching, whole_server,
};
use super::product_read::listed;
use super::scripted_server::{AZURE, Collector, LASTING_MS, Owner, Right, Server, Wait, with_open_transaction};
use super::shard::minutes_before_an_hour_ends;
use culprit_mssql_provider::native_test_support::scripted::RecordedHours;
use culprit_protocol::WarehouseFleetRow;
use std::collections::BTreeMap;

/// The query history of the hour that ends in between is read while somebody still waits.
const HOUR_ENDS_AFTER: i64 = 10;
const POLLS: [usize; 6] = [3, 8, 15, 25, 40, 60];

fn waits_for_a_lock() -> Wait {
    let (kind, page) = ("LCK_M_X", "KEY: 7:72057594047234048 (8194443284a0)");
    Wait { session: 301, kind, page, ms: LASTING_MS, has_statement: true, owner: Owner::Login }
}

#[tokio::test(start_paused = true)]
async fn an_open_incident_stays_in_the_list_while_other_reads_of_its_database_are_analysed() {
    let mut shop = Server::new(SHOP, vec![vec![waits_for_a_lock()]; 90]);
    (shop.edition, shop.scripts, shop.as_polled) = (AZURE, scripts(), with_open_transaction);
    let first_ends = minutes_before_an_hour_ends(HOUR_ENDS_AFTER).await;
    let hours = vec![vec![]; 3];
    shop.hours = Some(RecordedHours {
        on_own_server: false,
        has_older: true,
        queries: vec![],
        first_ends,
        hours,
        shows_plans: true,
    });
    let collector = watching(vec![shop]).await;
    let mut said = vec![];
    for polls in POLLS {
        collector.polls(polls).await;
        collector.delivers_the_rest().await;
        let list = listed(&collector.reader().await).await;
        let [row] = list.rows.as_slice() else { panic!("one database: {list:#?}") };
        let has_open = (row.active_incidents, row.uncertain_incidents, row.needs_attention());
        said.push((polls, has_open, row.latest_observed_until.clone(), row.freshness));
    }
    assert!(said.iter().all(|(_, open, ..)| *open == (1, 0, true)), "it's open all the time: {said:#?}");
}

/// Its rows by the name of the connection, after so many polls.
async fn rows_after(collector: &Collector, polls: usize) -> BTreeMap<String, WarehouseFleetRow> {
    collector.polls(polls).await;
    collector.delivers_the_rest().await;
    let list = listed(&collector.reader().await).await;
    assert!(list.discovery_complete, "{:?}", list.gaps);
    list.rows.into_iter().map(|row| (row.connection_alias.clone().unwrap(), row)).collect()
}

/// The shop and another database are on the server that is short of memory, and a third one is on a server that isn't.
/// Whoever looks at the list has to see it at both, and at both only as long as it goes on.
#[tokio::test(start_paused = true)]
async fn the_row_of_each_database_says_what_its_own_server_is_short_of() {
    // One minute more, and the request is a long one, which is a trouble of the shop itself.
    const LASTS: usize = 5;
    let wait = waits_for_memory();
    let mut shop = shop(QUIET_POLLS, &wait);
    let mut whole = whole_server(&shop, QUIET_POLLS, &wait);
    for server in [&mut shop, &mut whole] {
        server.waits.truncate(QUIET_POLLS + LASTS);
        server.waits.resize(QUIET_POLLS + 60, vec![]);
    }
    let quiet = |database: &str| {
        let mut other = Server::new(database, vec![vec![]; QUIET_POLLS + 60]);
        (other.edition, other.scripts, other.first_census) = (shop.edition, scripts(), shop.first_census);
        other
    };
    let (beside, elsewhere) = (quiet("stock"), quiet("orders").on_machine("another_host"));
    let collector = watching(vec![shop, whole, beside, elsewhere]).await;

    let rows = rows_after(&collector, QUIET_POLLS + LASTS).await;
    assert_eq!(rows.keys().collect::<Vec<_>>(), ["orders", SHOP, "stock"], "a list of databases");
    for database in [SHOP, "stock"] {
        let says = rows[database].at_the_server.as_deref().unwrap_or_default();
        assert!(says.contains(SERVER) && says.contains(MEMORY), "{database}: {says}");
        assert!(rows[database].needs_attention(), "{database}");
        assert_eq!(rows[database].active_incidents, 0, "{database} has none of its own");
    }
    assert_eq!(rows["orders"].at_the_server, None, "its server is fine");

    let rows = rows_after(&collector, QUIET_POLLS + 50).await;
    let still: Vec<_> = rows.values().filter_map(|row| row.at_the_server.as_ref()).collect();
    assert!(still.is_empty(), "it's over: {still:?}");
}

/// In a pool, a login may see nothing of the server. Then the server has no incident, and the database keeps its own.
#[tokio::test(start_paused = true)]
async fn a_database_shows_its_own_incident_if_nobody_sees_the_one_of_its_server() {
    let mut servers = only_the_shop_shows_it(12);
    servers[1].lacks = Some(Right::SeeTasks);
    let collector = watching(servers).await;
    let row = rows_after(&collector, QUIET_POLLS + 4).await.remove(SHOP).unwrap();
    assert_eq!((row.active_incidents, &row.at_the_server), (1, &None));
    assert!(row.needs_attention());
}
