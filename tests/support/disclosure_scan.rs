//! A file-backed SQLite source and the application log that supplies its one statement.
use super::disclosure_probe::{VALUE, violation};
use culprit_workspace::{AgentAccess, NewConnection, Workspace};
use std::path::Path;

pub fn install_scan(ws: &Workspace, root: &Path) -> String {
    let database = root.join("empty.sqlite");
    std::fs::write(&database, []).unwrap();
    let sql = format!("SELECT name FROM sqlite_schema WHERE name = '{VALUE}'");
    assert!(violation(&sql).is_some());
    let path = root.join("queries.jsonl");
    std::fs::write(&path, format!("{}\n", serde_json::json!({"sql":sql, "ms":12}))).unwrap();
    ws.connections()
        .add(NewConnection {
            name: "local".into(),
            input: format!("sqlite://{}", database.display()).into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access("local", AgentAccess::Stats).unwrap();
    ws.connections().set_query_log("local", Some(&path)).unwrap();
    sql
}
