//! The JSON of one report from a local capture: its first entries, and how many there are beside them.
use culprit_model::coverage::SourceState;
use serde_json::{Value, json};

pub const ENTRY_LIMIT: usize = 5;

pub fn summary(
    title: &str,
    text: &str,
    state: Option<SourceState>,
    reason: Option<&str>,
    limitations: &[impl serde::Serialize],
    available: usize,
    entries: Vec<Value>,
) -> Value {
    json!({"title":title,"summary":text,"source_state":state,"source_reason":reason,"limitations":limitations,
        "entries_available":available,"entries_presented":entries.len(),"entries_omitted":available.saturating_sub(entries.len()),"entries_limited":available>ENTRY_LIMIT,"entries":entries})
}
