//! Project admitted catalog partition bounds for the shared range policy.
use super::support::parse_epoch_seconds;
use crate::{EngineAccess, SnapshotDraft as Snapshot};
use culprit_check_kit::partition_tail::ExpiringPartition;

/// The range-partitioned tables whose last partition ends, or ended, within a week. sequence-capacity reports them on
/// engines table-bloat doesn't run on.
pub(crate) fn expiring_partitions(snapshot: &Snapshot, access: EngineAccess) -> Vec<ExpiringPartition> {
    if access.profile().partition_tail() != crate::engines::PartitionTail::FromCatalog {
        return Vec::new();
    }
    let Some(now_epoch) = parse_epoch_seconds(snapshot.taken_at.as_str()) else {
        return Vec::new();
    };
    let mut by_parent: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for t in &snapshot.tables {
        if let Some(parent) = t.partition_of.as_deref() {
            if let Some(bound) = t.storage.as_ref().and_then(|s| s.partition_bounds().into_iter().next()) {
                let parent_qual = if parent.contains('.') || t.schema.is_empty() {
                    parent.to_string()
                } else {
                    format!("{}.{parent}", t.schema)
                };
                let entry = by_parent.entry(parent_qual).or_default();
                if !entry.iter().any(|(name, _)| name == &t.name) {
                    entry.push((t.name.clone(), bound.to_string()));
                }
            }
        } else if let Some(storage) = t.storage.as_ref() {
            let parent = t.qualified();
            for bound in storage.partition_bounds() {
                let (expr, part_name) = bound
                    .rsplit_once("):")
                    .map(|(left, right)| (format!("{left})"), right.to_string()))
                    .unwrap_or_else(|| (bound.to_string(), t.name.clone()));
                let entry = by_parent.entry(parent.clone()).or_default();
                if !entry.iter().any(|(name, _)| name == &part_name) {
                    entry.push((part_name, expr));
                }
            }
        }
    }
    culprit_check_kit::partition_tail::expiring_partitions(by_parent, now_epoch, parse_range_upper_bound)
}

pub(super) fn parse_range_upper_bound(bound: &str) -> Option<(String, f64)> {
    let literal = if bound.to_ascii_uppercase().starts_with("FOR VALUES FROM") {
        culprit_postgres_knowledge::family::partition_bound::range_upper_literal(bound)?
    } else {
        culprit_mysql_knowledge::operations::range_upper_literal(bound)?
    };
    if literal.is_empty() {
        return None;
    }
    let epoch = if literal.contains(['T', ' ']) {
        parse_epoch_seconds(literal)?
    } else if literal.len() == 10 {
        parse_epoch_seconds(&format!("{literal}T00:00:00Z"))?
    } else {
        return None;
    };
    Some((literal.to_string(), epoch))
}

#[cfg(test)]
mod tests {
    use super::{EngineAccess, ExpiringPartition, Snapshot, parse_epoch_seconds, parse_range_upper_bound};
    #[test]
    fn supported_catalog_bounds_keep_the_same_boundary() {
        let expected = parse_epoch_seconds("2026-10-14T00:00:00Z").unwrap();
        for bound in ["FOR VALUES FROM ('2026-10-13') TO ('2026-10-14')", "VALUES LESS THAN ('2026-10-14')"] {
            assert_eq!(parse_range_upper_bound(bound), Some(("2026-10-14".into(), expected)));
        }
        assert_eq!(parse_range_upper_bound("VALUES LESS THAN (MAXVALUE)"), None);
    }
}
