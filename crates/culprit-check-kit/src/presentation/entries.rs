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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_says_whether_five_entries_were_enough() {
        let of = |available| summary("", "", None, None, &[""; 0], available, vec![Value::Null; 5]);
        for (available, limited, omitted) in [(5, false, 0), (6, true, 1)] {
            let report = of(available);
            assert_eq!((&report["entries_limited"], &report["entries_omitted"]), (&json!(limited), &json!(omitted)));
        }
    }
}
