//! Recognize and bound text EXPLAIN before decoding its fields.

use culprit_model::{
    Error, Result,
    plan::{MAX_PLAN_DEPTH, too_deep},
    t,
};

#[cfg(feature = "plan-codecs")]
mod decoder;
#[cfg(feature = "plan-codecs")]
pub(super) use decoder::to_json;

pub(super) fn recognized(text: &str) -> bool {
    let first = text.trim_start().lines().next().unwrap_or("").trim();
    if first.starts_with("-> ") || first.starts_with(['{', '[', '<']) {
        return false;
    }
    ["(cost=", "(actual ", "(never executed)"].iter().any(|marker| first.contains(marker))
        || text.lines().any(|line| line.trim_start().starts_with("->  "))
}

pub(super) fn require_operator_depth(text: &str) -> Result<()> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let first = lines.next().ok_or_else(|| Error::invalid(t!("engine.plans.no_nodes")))?;
    let base = indent(first);
    // Markers such as a SubPlan label keep their parent's depth.
    let mut frames = vec![(0, 1)];
    for line in lines {
        let col = indent(line).saturating_sub(base);
        if col == 0 {
            break;
        }
        while frames.last().is_some_and(|(header_col, _)| *header_col >= col) {
            frames.pop();
        }
        let parent_depth = frames.last().map_or(0, |(_, depth)| *depth);
        let body = line.trim();
        if let Some(operator) = body.strip_prefix("->") {
            if parent_depth >= MAX_PLAN_DEPTH {
                return Err(too_deep());
            }
            let header_col = col + body.len() - operator.trim_start().len();
            frames.push((header_col, parent_depth + 1));
        } else if is_marker(body) {
            frames.push((col, parent_depth));
        }
    }
    Ok(())
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_marker(body: &str) -> bool {
    let first = body.split_whitespace().next().unwrap_or("");
    matches!(first, "InitPlan" | "SubPlan" | "CTE") && !body.contains(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_preflight_counts_operators_and_skips_subplan_labels() {
        let mut text = String::from("Result  (cost=0..1 rows=1 width=4)");
        for level in 1..=MAX_PLAN_DEPTH {
            let indent = " ".repeat(8 * level);
            text.push_str(&format!("\n{indent}SubPlan {level}"));
            if level == MAX_PLAN_DEPTH {
                assert!(require_operator_depth(&text).is_ok());
            }
            text.push_str(&format!("\n{indent}  ->  Result"));
        }
        assert_eq!(require_operator_depth(&text).unwrap_err().message, too_deep().message);
    }
}
