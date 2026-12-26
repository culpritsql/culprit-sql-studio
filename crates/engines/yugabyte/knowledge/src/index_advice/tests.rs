use crate::analysis_policy::ANALYSIS_POLICY;
use culprit_check_kit::{
    engine_policy::AnalysisPolicies, index_remedy::ExistingIndexAdvice, test_support::ScanFixture,
};
use culprit_model::{
    AdviceDisclosure, Fix, IndexState, MissingIndexPart, MissingIndexParts, PartOwner, PartitionKind, PresentIndexPart,
    RelationName, catalog::IndexStat,
};
use culprit_yugabyte_portable::{PARTITIONED_TABLE_KIND, PROFILE};

fn part(table: &str, present: Option<(&str, bool)>) -> MissingIndexPart {
    MissingIndexPart {
        schema: "app".into(),
        table: table.into(),
        partition: PartitionKind::Table,
        part_of: PartOwner::Index(RelationName { schema: "app".into(), name: "by_kind".into() }),
        present: present.map(|(name, attached)| PresentIndexPart { name: name.into(), attached, valid: false }),
    }
}

fn fix(listed: Vec<MissingIndexPart>) -> Fix {
    let index = IndexStat {
        is_disabled: true,
        state: Some(IndexState::Incomplete),
        missing_parts: Some(MissingIndexParts {
            count: u32::try_from(listed.len()).unwrap(),
            listed,
            ..MissingIndexParts::default()
        }),
        ..serde_json::from_value(serde_json::json!({
            "schema": "app", "table": "events", "name": "by_kind", "kind": "lsm", "columns": ["kind"], "include": [],
            "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": true,
            "definition": "CREATE INDEX by_kind ON ONLY app.events USING lsm (kind HASH, id ASC)"
        }))
        .unwrap()
    };
    let scan = ScanFixture::of(&PROFILE).admit();
    let policies = AnalysisPolicies::new([&ANALYSIS_POLICY]).unwrap();
    let advice = policies.modify_existing_index(&scan.base().fields().server, scan.engine(), &index, &[]);
    let ExistingIndexAdvice::Applicable(fix) = advice else { panic!("YugabyteDB has something to say about it") };
    fix
}

/// The node keeps each key as it is in the whole index, so a part can be attached. Nobody waits, so there's no limit.
#[test]
fn an_index_that_a_partition_lacks_is_completed() {
    let fix = fix(vec![part("events_2", None)]);
    let sql = fix.sql.unwrap().render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap();
    let lines: Vec<_> = sql.lines().collect();
    assert_eq!(lines[0], "CREATE INDEX ix_events_2_kind ON app.events_2 USING lsm (kind HASH, id ASC);");
    assert!(lines[1].starts_with("-- Attach a part only if"), "{sql}");
    assert_eq!(lines[2..], ["ALTER INDEX app.by_kind ATTACH PARTITION app.ix_events_2_kind;"]);
    assert!(fix.summary.contains("events_2") && fix.summary.contains("isn't complete"), "{}", fix.summary);
}

/// `REINDEX not supported yet`, and `cannot drop index … because index … requires it`.
#[test]
fn a_failed_part_that_is_attached_can_only_go_with_the_whole_index() {
    let lost = fix(vec![part("events_1", None), part("events_2", Some(("bad_2", true)))]);
    assert!(lost.sql.is_none(), "whatever the others get, the index stays invalid");
    assert!(lost.summary.contains("bad_2") && lost.summary.contains("Drop by_kind"), "{}", lost.summary);

    let not_attached = fix(vec![part("events_2", Some(("bad_2", false)))]);
    assert!(!not_attached.summary.contains("Drop by_kind"), "{}", not_attached.summary);
    assert!(not_attached.summary.contains("bad_2 is there, but not valid"), "{}", not_attached.summary);
}

#[test]
fn only_a_partitioned_table_gets_its_index_in_parts() {
    let told = |kind| format!("{:?}", (ANALYSIS_POLICY.new_index_cost)(kind));
    assert_ne!(told(Some(PARTITIONED_TABLE_KIND)), told(None));
    assert_eq!(told(Some("docdb")), told(None));
}
