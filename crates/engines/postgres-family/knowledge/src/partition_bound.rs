//! PostgreSQL and YSQL record a single bound on each child table.
use culprit_check_kit::partition_tail::PartitionBounds;

pub const BOUNDS: PartitionBounds = PartitionBounds::ChildRows(range_upper_literal);

/// Only a single quoted upper endpoint describes an expiry date. DEFAULT,
/// MAXVALUE and multi-column ranges cannot establish a last calendar day.
fn range_upper_literal(bound: &str) -> Option<&str> {
    const PREFIX: &str = "FOR VALUES FROM (";
    let bound = bound.trim();
    if !bound.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let rest = &bound[PREFIX.len()..];
    let to = rest.to_ascii_uppercase().find(") TO (")?;
    let lower = rest[..to].trim();
    if !lower.eq_ignore_ascii_case("MINVALUE") && scalar(lower).is_none() {
        return None;
    }
    scalar(rest.get(to + ") TO (".len()..)?.strip_suffix(')')?.trim())
}

fn scalar(value: &str) -> Option<&str> {
    let literal = value.strip_prefix('\'')?.strip_suffix('\'')?.trim();
    (!literal.is_empty() && !literal.contains('\'')).then_some(literal)
}
