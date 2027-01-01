//! Which rowgroups belong to the index that was asked for.
use super::*;
use crate::reads::Scope;
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::SourcePartition;

fn rowgroup() -> MssqlColumnstoreRowgroup {
    MssqlColumnstoreRowgroup {
        context: NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "db", "original.invalid", 1433, None).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: crate::ID,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("machine"),
                    native: NativeIdentity::new("instance"),
                }),
                epoch: Some("native-process-and-db".into()),
            },
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        },
        target: MssqlColumnstoreTarget {
            table: MssqlObjectIdentity {
                database_id: 7,
                object_id: 100,
                created_without_offset: "2019-01-01T00:00:00.000".into(),
            },
            index_id: 1,
            table_modified_without_offset: "2019-01-01T00:00:00.000".into(),
            partition_number: Some(1),
        },
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        partition_number: 1,
        row_group_id: 0,
        index_type: 5,
        delta_store_hobt_id: None,
        state: 3,
        total_rows: Some(culprit_model::Counter::new(2)),
        deleted_rows: Some(culprit_model::Counter::new(0)),
        size_bytes: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
    }
}

/// Report these rows as the answer to the question that `asked` belongs to.
fn report(asked: MssqlColumnstoreRowgroup, rows: &[(&str, &MssqlColumnstoreRowgroup)]) -> Result<usize> {
    let coverage = StateSourceCoverage::collected(SOURCE.into(), rows.len() as u32);
    let scope = Scope { target: &asked.target, seen: &asked.index_type, database_writable: true };
    let original = Original::new(asked.context, scope, &coverage)?;
    explain(Reported::new(original, rows.iter().copied().map(Ok), true)?).map(|report| report.entries.len())
}

#[test]
fn same_ids_from_another_native_owner_target_kind_or_clock_never_attach() {
    let row = rowgroup();
    let key = row.key().unwrap();
    assert_eq!(report(rowgroup(), &[(&key, &row)]).unwrap(), 1);
    for change in ["member", "kind", "target", "clock"] {
        let mut other = rowgroup();
        match change {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.context.partition else {
                    panic!()
                };
                member.native.id = "foreign".into();
            }
            "kind" => other.index_type = 6,
            "target" => other.target.index_id = 2,
            _ => other.context.observed_until = other.context.observed_from.clone(),
        }
        assert!(report(other, &[(&key, &row)]).is_err(), "{change}");
    }
    assert!(report(rowgroup(), &[(&key, &row), (&key, &row)]).is_err(), "the same rowgroup twice");
    assert!(report(rowgroup(), &[("another-key", &row)]).is_err(), "a row under another key");
}

#[test]
fn only_a_report_that_misses_row_groups_says_so() {
    let row = rowgroup();
    let key = row.key().unwrap();
    let limitations = |coverage: StateSourceCoverage, rows: &[(&str, &MssqlColumnstoreRowgroup)]| {
        let scope = Scope { target: &row.target, seen: &row.index_type, database_writable: true };
        let original = Original::new(row.context.clone(), scope, &coverage).unwrap();
        let read = Reported::new(original, rows.iter().copied().map(Ok), coverage.records as usize == rows.len());
        let report = explain(read.unwrap()).unwrap();
        (report.source.state, report.limitations.contains(&t!("view.columnstore_rowgroups.partial")))
    };
    let source = || SOURCE.to_owned();
    let one = [(key.as_str(), &row)];
    assert_eq!(limitations(StateSourceCoverage::collected(source(), 1), &one), (SourceState::Collected, false));
    assert_eq!(limitations(StateSourceCoverage::collected(source(), 2), &one), (SourceState::Partial, true));
    assert_eq!(limitations(StateSourceCoverage::collected(source(), 1), &[]), (SourceState::Unavailable, true));
}
