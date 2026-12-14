//! Project admitted catalog partition bounds for the shared range policy.
use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::partition_tail::ExpiringPartition;
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_model::Severity;
use culprit_model::catalog::PartitionExpiryFacts;
use culprit_model::engine_access::EngineAccess;

/// The range-partitioned tables whose last partition ends, or ended, within a week. sequence-capacity reports them on
/// engines table-bloat doesn't run on.
pub(crate) fn expiring_partitions(snapshot: &Snapshot, access: EngineAccess) -> Vec<ExpiringPartition> {
    if access.profile().partition_tail() != culprit_model::PartitionTail::FromCatalog {
        return Vec::new();
    }
    let from_raw = expiring_from_raw_bounds(snapshot);
    if !from_raw.is_empty() {
        return from_raw;
    }
    // Redacted snapshots carry typed PartitionExpiryFacts derived before partition_bound literals were masked.
    let mut seen_parents = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for t in &snapshot.tables {
        let Some(facts) = t.storage.as_ref().and_then(|s| s.partition_expiry.as_ref()) else {
            continue;
        };
        if !facts.is_valid() || !seen_parents.insert(facts.parent.clone()) {
            continue;
        }
        out.push(ExpiringPartition {
            parent: facts.parent.clone(),
            parts: facts.parts as usize,
            last_part: facts.last_part.clone(),
            bound_literal: facts.ends_on.clone(),
            days_remaining: facts.days_remaining,
            severity: if facts.days_remaining <= 2.0 { Severity::High } else { Severity::Medium },
        });
    }
    out
}

/// Compute typed partition-expiry facts from raw catalog bounds prior to redaction, paired with the table index that
/// owns the expiring partition (the child partition row on PostgreSQL-family or the parent row on MySQL).
pub(crate) fn compute_partition_expiry_facts(
    snapshot: &Snapshot,
    profile: &culprit_model::Profile,
) -> Vec<(usize, PartitionExpiryFacts)> {
    if profile.partition_tail() != culprit_model::PartitionTail::FromCatalog {
        return Vec::new();
    }
    let expiring = expiring_from_raw_bounds(snapshot);
    let mut out = Vec::new();
    for item in expiring {
        let ends_on = item.bound_literal.get(..10).unwrap_or(&item.bound_literal).to_string();
        let Ok(parts) = u32::try_from(item.parts) else {
            continue;
        };
        let facts = PartitionExpiryFacts {
            parent: item.parent.clone(),
            parts,
            last_part: item.last_part.clone(),
            ends_on,
            days_remaining: item.days_remaining,
        };
        if !facts.is_valid() {
            continue;
        }
        let target_idx = snapshot
            .tables
            .iter()
            .position(|t| {
                if let Some(parent) = t.partition_of.as_deref() {
                    let parent_qual = if parent.contains('.') || t.schema.is_empty() {
                        parent.to_string()
                    } else {
                        format!("{}.{parent}", t.schema)
                    };
                    parent_qual == item.parent && t.name == item.last_part
                } else {
                    t.qualified() == item.parent
                }
            })
            .or_else(|| snapshot.tables.iter().position(|t| t.qualified() == item.parent));
        if let Some(idx) = target_idx {
            out.push((idx, facts));
        }
    }
    out
}

fn expiring_from_raw_bounds(snapshot: &Snapshot) -> Vec<ExpiringPartition> {
    let Some(now_epoch) = parse_epoch_seconds(snapshot.taken_at.as_str()) else {
        return Vec::new();
    };
    let mut by_parent: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for t in &snapshot.tables {
        if let Some(parent) = t.partition_of.as_deref() {
            if let Some(bound) = t.storage.as_ref().and_then(|s| s.parsed_options().partition_bounds().next()) {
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
            for bound in storage.parsed_options().partition_bounds() {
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
    use super::{parse_epoch_seconds, parse_range_upper_bound};
    use crate::analysis::waits::snapshot_with;
    use crate::{SnapshotDraft, TableStorage};
    use culprit_model::catalog::options;
    use culprit_portable_roster::engine_ids;

    const CHILD: &str = "FOR VALUES FROM ('2026-10-01') TO ('2026-11-01')";
    const PARENT: &str = "VALUES LESS THAN ('2026-11-01'):p202610";

    fn catalog(engine: culprit_model::EngineId, bounds: &[&str]) -> SnapshotDraft {
        let mut snapshot = snapshot_with(engine);
        snapshot.taken_at = "2026-10-30T12:00:00Z".into();
        snapshot.tables.truncate(1);
        let table = &mut snapshot.tables[0];
        table.name = "events".into();
        table.schema = "public".into();
        table.partition_of = None;
        table.storage = Some(TableStorage::default());
        for (i, bound) in bounds.iter().enumerate() {
            let mut child = snapshot.tables[0].clone();
            child.name = format!("events_{i}");
            child.partition_of = Some("public.events".to_owned());
            child.storage.as_mut().unwrap().options.push(options::partition_bound(bound));
            snapshot.tables.push(child);
        }
        snapshot
    }

    fn share(snapshot: &SnapshotDraft) -> SnapshotDraft {
        let roster = culprit_portable_roster::builtin_roster();
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, snapshot)).unwrap()
    }

    fn expires_at(snapshot: &SnapshotDraft) -> Vec<usize> {
        snapshot
            .tables
            .iter()
            .enumerate()
            .filter_map(|(row, table)| table.storage.as_ref()?.partition_expiry.as_ref().map(|_| row))
            .collect()
    }

    #[test]
    fn only_the_bounds_own_row_may_carry_partition_expiry_through_sharing() {
        let mut snapshot = catalog(engine_ids::POSTGRES, &[CHILD]);
        assert_eq!(expires_at(&share(&snapshot)), vec![1]);
        snapshot.tables.reverse();
        assert_eq!(expires_at(&share(&snapshot)), vec![0]);
    }

    #[test]
    fn catalog_partition_decoding_requires_the_owners_layout_and_grammar() {
        for engine in [engine_ids::POSTGRES, engine_ids::YUGABYTE] {
            for foreign in [PARENT, "VALUES LESS THAN ('2026-11-01')", "FOR VALUES FROM ('a') TO ('2026-11-01', 2)"] {
                assert!(expires_at(&share(&catalog(engine.clone(), &[foreign]))).is_empty(), "{engine:?} {foreign}");
            }
        }
        for foreign in [CHILD, "VALUES LESS THAN ('2026-11-01', 2):p202610", "VALUES LESS THAN ('2026-11-01'):"] {
            let mut snapshot = catalog(engine_ids::MYSQL, &[]);
            snapshot.tables[0].storage.as_mut().unwrap().options.push(options::partition_bound(foreign));
            assert!(expires_at(&share(&snapshot)).is_empty(), "{foreign}");
        }
    }

    #[test]
    fn missing_or_conflicting_partition_observations_cannot_establish_the_last_bound() {
        let mut snapshot = catalog(engine_ids::POSTGRES, &[CHILD, CHILD]);
        snapshot.tables[2].storage = None;
        assert!(expires_at(&share(&snapshot)).is_empty());
        snapshot.tables.pop();
        snapshot.tables[1].storage.as_mut().unwrap().options.push(options::partition_bound("DEFAULT"));
        assert!(expires_at(&share(&snapshot)).is_empty());
        let mut mysql = catalog(engine_ids::MYSQL, &[]);
        let storage = mysql.tables[0].storage.as_mut().unwrap();
        storage.options =
            vec![options::partition_bound(PARENT), options::partition_bound("VALUES LESS THAN (MAXVALUE):p202610")];
        assert!(expires_at(&share(&mysql)).is_empty());
    }

    #[test]
    fn supported_catalog_bounds_keep_the_same_boundary() {
        let expected = parse_epoch_seconds("2026-10-14T00:00:00Z").unwrap();
        for bound in ["FOR VALUES FROM ('2026-10-13') TO ('2026-10-14')", "VALUES LESS THAN ('2026-10-14')"] {
            assert_eq!(parse_range_upper_bound(bound), Some(("2026-10-14".into(), expected)));
        }
        assert_eq!(parse_range_upper_bound("VALUES LESS THAN (MAXVALUE)"), None);
    }
}
