//! What a node says about itself before and after every read, and the names that the recordings of the reads have in common.
use super::servers::NEWEST;
use crate::{
    family::{
        catalog::withheld_sql,
        scripted::{Answers, row},
    },
    own_node::OwnNode,
    probe::{BACKEND_PID_SQL, decode_probe, identity_sql, instruments_sql, probe_sql},
    reads::native::metadata::Metadata,
};
use culprit_model::{DatabaseIdentity, releases::Release};
use culprit_protocol::{NativeReadContext, declared_reads::test_support::CUSTOMER_VALUE, text_query::Row};

pub const NODE: &str = "3d2d9e10555b4ae2a683a8402505e416";
pub const OTHER_NODE: &str = "3d2d9e10555b4ae2a683a8402505e417";
/// The OID of its database.
pub const DATABASE: &str = "42";
pub const BACKEND: &str = "2020-01-01T05:30:00.000001Z";
pub const REQUEST: &str = "2020-01-01T05:59:00.000002Z";
pub const NOW: &str = "2020-01-01T06:00:00.000003Z";

/// A statement of a customer, with one of his values in it.
pub fn statement() -> String {
    format!("SELECT * FROM orders WHERE note = '{CUSTOMER_VALUE}'")
}

/// A node of this release that has every instrument and shows everything to the login.
pub fn node(release: &Release) -> Answers {
    of_server(&probe_of(release))
}

fn probe_of(release: &Release) -> Row {
    let version = format!("PostgreSQL 15.12-YB-{}.0.0-b1", release.name);
    let mut changes = vec![
        ("version", Some(version.as_str())),
        ("statement_schema", Some("public")),
        ("ash_request_ids", Some("t")),
        ("ash_sessions", Some("t")),
        ("metrics", Some("on")),
        ("rpc_metrics", Some("on")),
        ("statement_info", Some("t")),
    ];
    changes.extend((release.numbers < NEWEST.numbers).then_some(("global_views", None)));
    probe(&changes)
}

/// What a server answers to the questions around each read.
pub fn of_server(probe: &Row) -> Answers {
    let one = |name, value| [row(&[(name, Some(value))])];
    let own = OwnNode::of_login(probe.text("version").as_deref());
    let hidden = ["tables", "filtered", "sequences"].map(|kind| (kind, Some("f")));
    Answers::default()
        .to([probe_sql()], [probe.clone()])
        .to([identity_sql(own)], [named(probe)])
        .to([instruments_sql()], [probe.clone()])
        .to([own.sql()], one("node", NODE))
        .to([BACKEND_PID_SQL], one("backend", "777"))
        .to([withheld_sql()], [row(&hidden)])
}

/// The same server, asked in one question who it is and who we are there.
fn named(probe: &Row) -> Row {
    let asked = ["version", "compatibility", "database", "oid", "now", "started", "role_oid", "all_stats"];
    let known = asked.map(|name| (name, probe.value(name).flatten()));
    row(&[&known[..], &[("node", Some(NODE)), ("backend", Some("777"))]].concat())
}

/// What a node says about itself, apart from these `changes`.
pub fn probe(changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = std::collections::BTreeMap::from([
        ("version", Some("PostgreSQL 15.12-YB-2026.1.2.0-b0")),
        ("compatibility", Some("150012")),
        ("database", Some("shop")),
        ("oid", Some(DATABASE)),
        ("now", Some(NOW)),
        ("started", Some("2020-01-01T05:00:00Z")),
        ("global_views", Some("f")),
        ("statement_schema", None),
        ("statement_info", Some("f")),
        ("cluster_statements", Some("f")),
        ("metrics", Some("f")),
        ("rpc_metrics", Some("f")),
        ("role_oid", Some("10")),
        ("all_stats", Some("t")),
    ]);
    fields.extend(changes.iter().copied());
    row(&fields.into_iter().collect::<Vec<_>>())
}

/// Which server a capture of this node is about.
pub fn context(release: &Release, host: &str, port: u16) -> NativeReadContext {
    let server = decode_probe(&probe_of(release), Some(NODE.into())).unwrap();
    let database = DatabaseIdentity::server(culprit_yugabyte_portable::ID, &server.database, host, port, None);
    let read = Metadata { probe: server, node: NODE.into(), backend: 777, database };
    read.completed_action_context(&read).unwrap()
}

/// How full a node is, with so many of its 1,000 bytes in use.
pub fn measured(id: &str, tracked: &str) -> Row {
    let known = [("cpu_user", "0.1"), ("cpu_system", "0.1"), ("total", "4000"), ("available", "2000")];
    let memory = [("free", "1000"), ("tracked", tracked), ("hard_limit", "1000"), ("soft_limit", "850")];
    let named = [("uuid", id), ("status", "OK")];
    let fields = [&named[..], &known, &memory].concat();
    row(&fields.iter().map(|(name, value)| (*name, Some(*value))).collect::<Vec<_>>())
}

/// A session of an application that writes.
pub fn actor(pid: &str, has_just_begun: bool) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some(DATABASE)),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("wait_event_type", Some("RPCWait")),
        ("wait_event", Some("TableWrite")),
        ("elapsed_ms", Some(if has_just_begun { "20" } else { "2000" })),
        ("query_id", Some("5")),
    ])
}

/// Only the history can say whether this is one of these sessions.
pub fn nameless_wait(is_over: bool) -> Row {
    let blocker = (!is_over).then_some("271eb7d968894163b4f92f6cdc82cd89");
    row(&[
        ("observed_at", Some(NOW)),
        ("settings", Some("3")),
        ("transactions", Some("2")),
        ("tablet", Some("a994aa242378432")),
        ("blocker", blocker),
        ("kind", Some("relation")),
        ("statements", Some("1")),
        ("longest_ms", Some("1500")),
        ("shortest_ms", Some("1500")),
    ])
}

pub fn long_wait() -> Row {
    row(&[
        ("node", Some(NODE)),
        ("request", Some("12345678-1111-2222-3333-444444444444")),
        ("query", Some("-42")),
        ("session_on", Some(NODE)),
        ("shown", Some("StorageFlush")),
        ("process", Some("42")),
        ("first", Some("2020-01-01T05:59:00Z")),
        ("last", Some("2020-01-01T05:59:40Z")),
    ])
}
