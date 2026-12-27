//! A workspace with the connection and the scan of one demo, and an agent that asks about it.

use super::SavedWorkspace;
use culprit_core::Report;
use culprit_mcp::{CulpritMcp, Options};
use culprit_model::Engine;
use culprit_workspace::{AgentAccess, NewConnection, Workspace};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) const DEMOS: [(&str, &str); 6] = [
    ("mssql-demo.report.json", "Server=demo.invalid;Database=shop"),
    ("pg-demo.report.json", "postgres://reader@demo.invalid/shop"),
    ("mysql-demo.report.json", "mysql://reader@demo.invalid/shop"),
    ("sqlite-demo.report.json", "shop.db"),
    ("yugabyte-demo.report.json", "postgres://reader@demo.invalid:5433/shop"),
    ("clickhouse-demo.json", "clickhouse://reader@demo.invalid/shop"),
];

pub(super) fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name)
}

pub(super) struct Demo {
    pub workspace: SavedWorkspace,
    pub ws: Arc<Workspace>,
    pub engine: Engine,
    pub server: CulpritMcp,
    connection: &'static str,
}

impl Demo {
    /// Adds the demo's connection to a workspace. The caller saves the scan, as it is or changed.
    pub fn open(workspace: SavedWorkspace, name: &str) -> (Self, Report) {
        Self::open_as("demo", workspace, name)
    }

    pub fn open_as(connection: &'static str, workspace: SavedWorkspace, name: &str) -> (Self, Report) {
        let (_, input) = DEMOS.iter().find(|(demo, _)| *demo == name).expect("a demo");
        let ws = workspace.workspace.clone();
        let scan = ws.reports().analyze_file(&fixture(name)).unwrap();
        let engine = ws.roster().require(&scan.snapshot.server.engine).unwrap();
        ws.connections()
            .add(NewConnection {
                name: connection.into(),
                input: (*input).into(),
                engine: Some(engine.id()),
                ..Default::default()
            })
            .unwrap();
        let server = CulpritMcp::new(ws.clone(), Options::default());
        (Self { workspace, ws, engine, server, connection }, scan)
    }

    pub fn save(&self, scan: &Report) {
        culprit_workspace::reports::save_for_connection(&self.ws, self.connection, scan).unwrap();
    }

    /// What an agent gets when it asks a tool about the demo.
    pub async fn ask(&self, access: AgentAccess, tool: &str, asks: &Value) -> Value {
        self.ws.set_agent_access(self.connection, access).unwrap();
        self.answer(tool, asks).await
    }

    /// The same with the access the connection has. Setting one makes it another connection for what was collected.
    pub async fn answer(&self, tool: &str, asks: &Value) -> Value {
        let mut args = asks.as_object().unwrap().clone();
        args.insert("connection".into(), json!(self.connection));
        let reply = self.server.handle("agreement", tool, args).await;
        let body = &reply.content[0].as_text().unwrap().text;
        assert_ne!(reply.is_error, Some(true), "{tool}: {body}");
        serde_json::from_str(body).unwrap()
    }
}
