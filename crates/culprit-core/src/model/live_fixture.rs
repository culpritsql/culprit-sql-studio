//! Live reads that no recording has.

use crate::telemetry::ActivityCensusRead;
use serde_json::{Value, json};

/// The session that has the memory for queries, and the one that waits for some.
pub const HAS_MEMORY: &str = "61";
pub const WAITS_FOR_MEMORY: &str = "62";

/// SQL Server shows two requests in one queue for memory, and what the one with some runs. It names nobody for this wait.
pub fn waits_for_query_memory(holder_sql: &str) -> ActivityCensusRead {
    let recorded = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/session-census.sample.json"));
    let mut recorded: Value = serde_json::from_str(recorded).unwrap();
    let mut read = recorded["mars"]["read"].take();
    let queue = json!({ "identity": culprit_model::NativeIdentity::new("pool-2-large"), "is_concluded": false });
    let has = |bytes: &str| {
        json!({
            "transaction_id": null, "nest_level": null, "statement_handle": null, "statement_context": null,
            "plan_hash": null, "query_memory": [{ "queue": queue, "reserved_bytes": bytes }]
        })
    };
    let [holder, waiter] = &mut read["observations"].as_array_mut().unwrap()[..] else { panic!("two requests") };
    holder["key"]["session"]["id"] = HAS_MEMORY.into();
    holder["session_context"]["native"]["data"]["request"] = has("4194304");
    holder["statement"] = json!(culprit_model::plan::DefinitionPayload::from_redacted_text(holder_sql.into()));
    waiter["key"]["session"]["id"] = WAITS_FOR_MEMORY.into();
    waiter["session_context"]["native"]["data"]["request"] = has("0");
    waiter["blocking_status"] = "unknown".into();
    waiter["wait"] = json!({
        "class": "execution-grant", "identified_resources": [], "native_type": "RESOURCE_SEMAPHORE",
        "elapsed_ms": "7000", "owners": [], "resources": null
    });
    serde_json::from_value(read).unwrap()
}
