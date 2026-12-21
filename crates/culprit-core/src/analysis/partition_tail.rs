//! Match the admitted engine's native inventory to the portable partition declaration.
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_model::{Engine, PartitionTail};

pub(super) fn policy(engine: Engine) -> Option<PartitionPolicy> {
    admitted(engine.spec(), crate::engines::native_spec(engine).catalog().partition_policy())
}

pub(crate) fn admitted(profile: &culprit_model::Profile, policy: Option<PartitionPolicy>) -> Option<PartitionPolicy> {
    policy.filter(|_| profile.partition_tail() == PartitionTail::FromCatalog)
}

pub(crate) fn for_sharing(
    policy: Option<PartitionPolicy>,
    snapshot: &crate::SnapshotDraft,
) -> Vec<(usize, culprit_model::catalog::PartitionExpiryFacts)> {
    let Some(policy) = policy else {
        return Vec::new();
    };
    policy.bounds().before_sharing(
        snapshot.taken_at.as_str(),
        snapshot.tables.iter().map(|table| &table.base),
        |storage| &storage.base,
    )
}

#[cfg(test)]
mod tests {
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
        let roster = culprit_portable_roster::builtin_roster();
        for owner in [engine_ids::POSTGRES, engine_ids::YUGABYTE, engine_ids::MYSQL] {
            let engine = crate::test_support::engine(&roster, &owner);
            let mut snapshot = if owner == engine_ids::MYSQL {
                let mut snapshot = catalog(owner.clone(), &[]);
                snapshot.tables[0]
                    .storage
                    .as_mut()
                    .unwrap()
                    .options
                    .push(options::partition_bound("VALUES LESS THAN ('2026-10-14'):p202610"));
                snapshot
            } else {
                catalog(owner.clone(), &["FOR VALUES FROM ('2026-10-13') TO ('2026-10-14')"])
            };
            snapshot.taken_at = "2026-10-13T12:00:00Z".into();
            let policy = super::policy(engine);
            let expiry = super::for_sharing(policy, &snapshot);
            assert_eq!(expiry.len(), 1, "{owner:?}");
            assert_eq!(expiry[0].1.ends_on, "2026-10-14");
            assert_eq!(expiry[0].1.days_remaining, 0.5);
            if owner == engine_ids::MYSQL {
                let storage = snapshot.tables[0].storage.as_mut().unwrap();
                storage.options = vec![options::partition_bound("VALUES LESS THAN (MAXVALUE):pmax")];
                assert!(super::for_sharing(policy, &snapshot).is_empty());
            }
        }
    }
}
