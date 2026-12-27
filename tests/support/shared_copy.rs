//! A scan that names two cached statements of SQL Server by their handles, for tests of the copy that somebody else opens.
use culprit_core::SnapshotDraft;
use culprit_model::{Digest, SourceId, SourceOutcome, SourceState, plan::REDACTION_VERSION};
use serde_json::{Value, json};

const GRANTS: &str = "memory grants per query";

/// The handles of one read. `batch` is the text that both plans have.
#[derive(Clone, Copy)]
pub struct Handles {
    pub batch: &'static str,
    pub plans: [&'static str; 2],
}

impl Handles {
    pub fn all(&self) -> [&'static str; 3] {
        [self.batch, self.plans[0], self.plans[1]]
    }
}

pub const HANDLES: Handles = Handles { batch: "0x0200A1B2C3D4", plans: ["0x0600E5F60718", "0x0600293A4B5C"] };
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub const OTHER_HANDLES: Handles = Handles { batch: "0x0200D1C2B3A4", plans: ["0x060018F7E6D5", "0x06005C4B3A29"] };

/// `scan` with a read of the plan cache: one batch that compares a column with `value` and was compiled twice.
pub fn with_cached_statements(
    mut scan: SnapshotDraft,
    handles: Handles,
    value: &str,
    executions: u32,
) -> SnapshotDraft {
    let text = format!("SELECT value FROM dbo.grant_input WHERE note = N'{value}'");
    let rows =
        handles.plans.iter().enumerate().map(|(at, plan)| statement(&text, handles.batch, plan, at + 1, executions));
    let source = json!({
        "source": GRANTS, "state": "partial", "records": 2, "complete_scope": false, "error_code": null, "stopped": null,
    });
    let read = json!({
        "capture": { "observation_id": "cached-grant-read", "revision": null },
        "description": {
            "target": { "scope": "database", "identity": scan.identity },
            "partition": { "kind": "instance-local", "member": instance(), "epoch": "process-generation-1" },
            "source": GRANTS,
            "continuity": "unverified",
            "observation": { "kind": "snapshot", "data": { "snapshot": {
                "dataset": { "mssql": "statement-grants" },
                "observed_from": "2026-10-11T12:00:00Z",
                "observed_until": "2026-10-11T12:00:01Z",
                "records": 2,
                "sources": [source],
            } } },
        },
        "observations": rows.collect::<Vec<_>>(),
    });
    let fact = json!({ "engine": "mssql", "fact": { "kind": "statement-grants", "data": read } });
    let row = json!({ "source": GRANTS, "scope": "database", "body": { "kind": "engine", "data": fact } });
    scan.observations.push(serde_json::from_value(row).unwrap());
    scan.sources.retain(|source| source.source != GRANTS);
    let source = SourceId::parse(GRANTS).unwrap();
    scan.sources.push(SourceOutcome { source, state: SourceState::Partial, reason: None });
    scan
}

fn instance() -> Value {
    let named = |id: &str| json!({ "id": id, "qualifiers": {} });
    json!({ "engine": "mssql", "kind": "instance", "namespace": named("instances"), "native": named("member-a") })
}

/// It got two gibibytes and used 40 mebibytes, which is what the check of memory grants reports.
fn statement(text: &str, batch: &str, plan: &str, generation: usize, executions: u32) -> Value {
    json!({
        "context": {
            "identity": {
                "plan_handle": plan,
                "sql_handle": batch,
                "statement_start_bytes": 0,
                "statement_end_bytes": -1,
                "created_without_offset": "2026-10-10T10:00:00.003",
                "plan_generation": generation.to_string(),
            },
            "database_id": 7,
            "query_hash": "0x0123456789ABCDEF",
            "origin": "application",
            "monitoring_template_id": null,
            "source_text_bytes": (text.encode_utf16().count() * 2).to_string(),
            "source_text_complete": true,
        },
        "statement": {
            "state": "available",
            "text": text,
            "sha256": Digest::sha256(text.as_bytes()),
            "redaction_version": REDACTION_VERSION,
        },
        "available_columns": ["execution_count", "total_grant_kb", "total_used_grant_kb"],
        "executions": executions.to_string(),
        "last_execution_without_offset": "2026-10-11T11:59:00.003",
        "total_grant_kibibytes": (2 * 1024 * 1024 * u64::from(executions)).to_string(),
        "total_used_kibibytes": (40 * 1024 * u64::from(executions)).to_string(),
        "last_grant_kibibytes": null,
        "last_used_kibibytes": null,
        "min_grant_kibibytes": null,
        "min_used_kibibytes": null,
        "max_grant_kibibytes": null,
        "max_used_kibibytes": null,
        "reset": { "kind": "unknown" },
    })
}
