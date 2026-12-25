//! Twenty requests wait for one session, which changed a procedure and left its transaction open. When the collector asks
//! about them, everybody has gone. The incident still says what the session ran and what the others waited for.

use super::scripted_server::{Collector, NAMED, Owner, Reply, Script, Server, Wait, string, text, with};
use chrono::{DateTime, Utc};
use culprit_mssql::activity::reads::held::fixture::details;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;

const SHOP: &str = "shop";
const CALLERS: i64 = 20;
const PROCEDURE: &str = "OBJECT: 7:245575913:0 ";
const TEXTS: &str = "texts";
const LOCKS: &str = "locks";
const NAMES: &str = "names";

/// Every name as long as SQL Server allows. The session that the others wait for has a transaction open.
fn as_polled(row: NativeRow) -> NativeRow {
    let long = |name: &str| text(format!("{name:ö<128}"));
    let row = with(&row, &[("program_name", long("app")), ("login_name", long("login")), ("host_name", long("host"))]);
    let session = row.columns().find(|(name, _)| *name == "session_id").unwrap().1.clone();
    if session != Val::Int(NAMED) {
        return row;
    }
    let open = [
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(900)),
        ("transaction_start", row.columns().find(|(name, _)| *name == "last_request_start").unwrap().1.clone()),
        ("transaction_opened_by_user", Val::Bool(true)),
    ];
    with(&row, &open)
}

/// SQL Server still has every text, and each one is longer than what the file of the capture has room for.
fn texts(_: &Server, parameters: &[SqlParameter], _: DateTime<Utc>) -> Vec<Reply> {
    let [SqlParameter::Text(wanted)] = parameters else { panic!("{parameters:?}") };
    let sql = |selector: &str| {
        if selector.contains(" session=") {
            "ALTER PROCEDURE dbo.load_orders AS SELECT id FROM dbo.orders".to_owned()
        } else {
            format!("EXEC dbo.load_orders; SELECT {}", vec!["amount"; 400].join(", "))
        }
    };
    let rows = wanted.split("<text ").skip(1).enumerate();
    vec![Ok(rows.map(|(ordinal, selector)| details(ordinal as i64, &sql(selector))).collect())]
}

fn name(_: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    vec![Ok(vec![NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("name", text("dbo.load_orders")),
        ("index_name", Val::Null),
        ("type", text("P")),
        ("read_at", text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())),
    ])])]
}

#[tokio::test(start_paused = true)]
async fn an_incident_with_twenty_callers_names_the_statement_and_the_procedure() {
    let caller = |index| Wait {
        session: 301 + index,
        kind: "LCK_M_S",
        page: PROCEDURE,
        ms: 3_000 + index,
        has_statement: true,
        owner: Owner::Login,
    };
    let mut server = Server::new(SHOP, vec![(0..CALLERS).map(caller).collect()]);
    server.as_polled = as_polled;
    server.scripts = vec![
        Script { recipe: TEXTS, asks: |_, sql| sql.contains("AS last_handle"), answers: texts },
        // Nobody holds the lock any more.
        Script { recipe: LOCKS, asks: |_, sql| sql.contains("/heads/head"), answers: |_, _, _| vec![Ok(vec![])] },
        Script { recipe: NAMES, asks: |_, sql| sql.contains("/locks/lock"), answers: name },
    ];
    let collector = Collector::new(vec![server]).await;
    // A follow-up that isn't complete fails the test here.
    collector.polls(3).await;
    collector.delivers_the_rest().await;
    let refused = collector.log.refused.lock().unwrap().clone();
    assert!(refused.is_empty(), "a diagnosis or one of its questions failed: {refused:?}");
    let delivered = collector.delivered().await;
    let mut asked = collector.servers.lock().unwrap()[SHOP].investigated.clone();
    asked.sort_unstable();
    assert_eq!(asked.iter().map(|(question, _)| *question).collect::<Vec<_>>(), [LOCKS, NAMES, TEXTS]);

    let last = delivered.incidents.iter().max_by_key(|row| string(row, "Revision").parse::<u32>().unwrap()).unwrap();
    let episodes = delivered.incidents.iter().map(|row| string(row, "EpisodeId"));
    assert_eq!(episodes.collect::<std::collections::BTreeSet<_>>().len(), 1, "one incident for one cause");
    let told = serde_json::to_string(last).unwrap();
    for sentence in [
        "ALTER PROCEDURE dbo.load_orders AS SELECT id FROM dbo.orders",
        "dbo.load_orders",
        &format!("Sessions left out: {}.", CALLERS - 11),
    ] {
        assert!(told.contains(sentence), "nobody reads {sentence:?}: {told}");
    }
}
