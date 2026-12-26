//! Twenty requests wait for one session, which changed a procedure and left its transaction open. When the collector asks
//! about them, they have given up. The incident still says what the session ran and what the others waited for.

use super::scripted_server::{
    Collector, NAMED, Owner, Reply, Script, Server, Wait, claims, parsed, string, text, with,
};
use chrono::{DateTime, Utc};
use culprit_mssql::activity::reads::held::fixture::{details, running};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql::sql_parameter::SqlParameter;
use serde_json::json;

const SHOP: &str = "shop";
const CALLERS: i64 = 20;
const PROCEDURE: &str = "OBJECT: 7:245575913:0 ";
const CHANGE: &str = "ALTER PROCEDURE dbo.load_orders AS SELECT id FROM dbo.orders";
const TRANSACTION: i64 = 900;
const TEXTS: &str = "texts";
const LOCKS: &str = "locks";
const NAMES: &str = "names";

/// Every name is as long as SQL Server allows, and every caller runs a statement of its own. The session that the others
/// wait for has a transaction open.
fn as_polled(row: NativeRow) -> NativeRow {
    let long = |name: &str| text(format!("{name:ö<128}"));
    let row = with(&row, &[("program_name", long("app")), ("login_name", long("login")), ("host_name", long("host"))]);
    let Some(&Val::Int(session)) = row.columns().find(|(name, _)| *name == "session_id").map(|(_, id)| id) else {
        panic!("{row:?}")
    };
    if session != NAMED {
        return running(&row, &format!("02{session:086X}"));
    }
    let open = [
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(TRANSACTION)),
        ("transaction_start", row.columns().find(|(name, _)| *name == "last_request_start").unwrap().1.clone()),
        ("transaction_opened_by_user", Val::Bool(true)),
    ];
    with(&row, &open)
}

/// SQL Server still has every text, and each one is longer than what the file of the capture has room for.
fn texts(_: &Server, parameters: &[SqlParameter], _: DateTime<Utc>) -> Vec<Reply> {
    let [SqlParameter::Text(wanted)] = parameters else { panic!("{parameters:?}") };
    let row = |selector: &str| {
        // The question doesn't list them in the order of their numbers.
        let ordinal = selector.strip_prefix("ordinal=\"").unwrap().split_once('"').unwrap().0.parse().unwrap();
        let is_last_batch = selector.contains(" session=");
        let call = format!("EXEC dbo.load_orders; SELECT {}", vec!["amount"; 400].join(", "));
        let row = details(ordinal, if is_last_batch { CHANGE } else { &call });
        // SQL Server says which batch the last one was.
        let last = [("last_handle", text("02".repeat(20))), ("last_database", Val::Int(7))];
        if is_last_batch { with(&row, &last) } else { row }
    };
    vec![Ok(wanted.split("<text ").skip(1).map(row).collect())]
}

/// The session still has the lock, and its transaction began in its last request.
fn lock(_: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let held =
        json!([{ "mode": "Sch-M", "status": "GRANT", "owner": "TRANSACTION", "owner_id": TRANSACTION.to_string() }]);
    vec![Ok(vec![NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("read_at", text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())),
        ("list", text("read")),
        ("locks", text(held.to_string())),
        ("locks_held", Val::Int(12)),
        ("all_visible", Val::Bool(true)),
        ("still_runs", Val::Bool(false)),
        ("still_idle", Val::Bool(true)),
        ("named_as_blocker", Val::Bool(false)),
        ("opened_by_user", Val::Bool(true)),
        ("connections", Val::Int(1)),
        ("began_in_last_request", Val::Bool(true)),
        ("clr_enabled", Val::Null),
        ("command", Val::Null),
        ("nest_level", Val::Null),
        ("requests", Val::Null),
        ("transaction_name", Val::Null),
        ("transaction_type", Val::Null),
        ("enlisted", Val::Null),
        ("bound", Val::Null),
        ("module_type", Val::Null),
        ("native", Val::Null),
        ("event_type", Val::Null),
        ("sent_as_such", Val::Null),
        ("named_parameters", Val::Null),
        ("started", text("shown")),
        ("has_service_broker", Val::Bool(true)),
        ("cursors", Val::Null),
    ])])]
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
        Script { recipe: LOCKS, asks: |_, sql| sql.contains("/heads/head"), answers: lock },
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
    let details = parsed(last, "Details");
    let participants = parsed(last, "Participants");
    let everybody = participants.as_array().unwrap();
    let named = NAMED.to_string();
    let blocker = everybody.iter().find(|one| one["id"] == named).unwrap();
    let [ran] = blocker["statements"].as_array().unwrap().as_slice() else { panic!("{blocker:#}") };
    assert_eq!(ran["kind"], "supported", "one of its statements took the lock, and nobody knows which: {blocker:#}");
    assert!(ran.to_string().contains("ALTER PROCEDURE"), "{ran:#}");
    let said = claims(last);
    assert!(said.contains("waited for a lock on dbo.load_orders."), "{said}");
    let left_out = format!("Sessions left out: {}.", CALLERS - 11);
    let reasons = details["entry"]["reasons"].to_string();
    assert!(reasons.contains(&left_out), "nobody reads {left_out:?}: {reasons}");
}
