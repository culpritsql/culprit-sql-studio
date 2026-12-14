//! PostgreSQL-family statement entries collapsed by value-list length.

use culprit_check_kit::workload_family::{FamilyPolicy, SampleSplit};

pub const POLICY: FamilyPolicy = FamilyPolicy { sample_split, ..FamilyPolicy::OBSERVED_ONLY };

fn sample_split(text: &str) -> Option<SampleSplit> {
    has_value_list(text).then_some(SampleSplit::Values)
}

/// An IN list, multi-row VALUES or ARRAY of parameters: what PostgreSQL entries of different lengths come from.
fn has_value_list(text: &str) -> bool {
    let t = text.to_ascii_lowercase().split_whitespace().collect::<Vec<_>>().join(" ").replace("( ", "(");
    [" in ($", " in($", "values ($", "values($", "array[$", "any(array[$"].iter().any(|m| t.contains(m))
}
