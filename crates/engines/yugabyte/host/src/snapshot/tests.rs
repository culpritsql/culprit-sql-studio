use super::{bind, split_workload};
use culprit_core::{Snapshot, SnapshotDraft, SnapshotNative};
use culprit_model::{
    Result, SnapshotBase,
    plan::PlanKind,
    workload::{PlanHistory, QueryEvidence},
};
use culprit_yugabyte_knowledge::{ID, plan_capture, statement_metrics::DocdbStatementMetrics};

fn demo() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap()
}

#[test]
fn acquired_workload_binds_current_and_retained_storage_work_at_their_original_positions() {
    let draft = demo();
    let mut workload = draft.checked_pair().unwrap().base().fields().workload.clone().unwrap();
    workload.queries.truncate(2);
    let ids = workload.queries.iter().map(|q| q.id.clone()).collect::<Vec<_>>();
    let plan = |requests| {
        plan_capture::parse(
            &format!(
                r#"[{{"Plan":{{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":1,"Storage Table Read Requests":{requests}}}}}]"#
            ),
            PlanKind::Estimated,
            None,
        )
    };
    let acquired = workload
        .try_map_queries(|position, query| {
            query.try_map_evidence(|_, _, row| {
                let selected = position == 1;
                let plan_history = row
                    .plan_history
                    .map(|history| -> Result<_> {
                        Ok(PlanHistory {
                            source: history.source,
                            kind: history.kind,
                            note: history.note,
                            captured_plan_id: selected.then(|| row.plans[0].id.clone()),
                            captured_plan: selected.then(|| plan(7)).transpose()?,
                        })
                    })
                    .transpose()?;
                Ok(QueryEvidence {
                    plan: selected.then(|| plan(0)).transpose()?,
                    plan_history,
                    costs: selected.then(|| DocdbStatementMetrics { read_requests: Some(0.0), ..Default::default() }),
                    plans: row.plans,
                    waits: row.waits,
                })
            })
        })
        .unwrap();
    let (workload, workload_native) = split_workload(Some(acquired)).unwrap();
    let mut fields = draft.checked_pair().unwrap().base().fields().clone();
    fields.workload = workload;
    let native = SnapshotNative { workload: workload_native, ..SnapshotNative::empty(ID) };
    let scan = Snapshot::from_parts(SnapshotBase::assemble(fields, Default::default()).unwrap(), native).unwrap();
    let workload = scan.into_draft().unwrap().workload.unwrap();
    assert_eq!(workload.queries.iter().map(|query| &query.id).collect::<Vec<_>>(), ids.iter().collect::<Vec<_>>());
    let absent = &workload.queries[0];
    assert!(absent.costs.is_none() && absent.plan.is_none());
    assert!(absent.plan_history.as_ref().unwrap().captured_plan.is_none());
    let selected = &workload.queries[1];
    let costs = selected.costs.as_ref().unwrap().own::<DocdbStatementMetrics>().unwrap();
    assert_eq!(costs.read_requests, Some(0.0));
    assert_eq!(costs.write_requests, None);
    let retained = selected.plan_history.as_ref().unwrap();
    assert_eq!(retained.captured_plan_id.as_ref(), Some(&selected.plans[0].id));
    for (plan, expected) in [(selected.plan.as_ref().unwrap(), 0.0), (retained.captured_plan.as_ref().unwrap(), 7.0)] {
        let Some(culprit_portable_roster::AnyNativePlan::Yugabyte(facts)) = plan.native() else {
            panic!("missing DocDB measurements")
        };
        assert_eq!(facts.nodes[&plan.root.id].read_requests, Some(expected));
    }
}

#[test]
fn yugabyte_scan_binds_docdb_storage_to_the_original_catalog_slot() {
    use culprit_model::catalog::TableStorage;
    use culprit_protocol::NativeRow;
    use culprit_yugabyte_knowledge::{
        catalog_scan::{DocdbTable, apply_storage},
        scan::{ScanFacts, YugabyteAcquisition},
    };

    #[derive(Clone, Copy)]
    struct Row<'a>(&'a [(&'a str, &'a str)]);
    impl NativeRow for Row<'_> {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(key, _)| *key == name).map(|(_, value)| Some(*value))
        }
    }

    let draft = demo();
    let mut fields = draft.checked_pair().unwrap().base().fields().clone();
    fields.workload = None;
    fields.tables.truncate(1);
    fields.indexes.clear();
    let schema = fields.tables[0].schema.clone();
    let name = fields.tables[0].name.clone();
    let props = Row(&[("schema", &schema), ("name", &name), ("is_colocated", "t"), ("num_tablets", "3")]);
    let input = |changed| {
        let mut fields = fields.clone();
        let storage = apply_storage(&mut fields.tables, &mut fields.indexes, &[props], &[Row(&[])]);
        fields.tables[0].storage = Some(TableStorage::default());
        if changed {
            fields.tables[0].name = "unrelated_relation".into();
        }
        let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
        YugabyteAcquisition::new(base, ScanFacts { storage, ..Default::default() }).unwrap()
    };
    let options = draft.options.as_ref().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[ID]).unwrap();
    let reopened = bind(input(false), options).unwrap().compose(roster.require(&ID).unwrap(), &roster).unwrap();
    let storage = reopened.tables[0].own::<DocdbTable>().unwrap();
    assert!(storage.colocated);
    assert_eq!(storage.tablets, Some(3));
    assert_eq!(storage.hash_key_columns, None);
    assert!(bind(input(true), options).is_err());
}

/// The first database of every cluster has the same OID. If a scan names it, two clusters look like one database.
#[test]
fn a_scan_does_not_say_that_the_oid_identifies_its_database() {
    use culprit_yugabyte_knowledge::scan::{ScanFacts, YugabyteAcquisition};
    let draft = demo();
    let admitted = |incarnation: Option<&str>| {
        let mut fields = draft.checked_pair().unwrap().base().fields().clone();
        fields.workload = None;
        fields.identity.as_mut().unwrap().incarnation = incarnation.map(Into::into);
        let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
        YugabyteAcquisition::new(base, ScanFacts::default()).is_ok()
    };
    assert!(admitted(None));
    assert!(!admitted(Some("16384")));
}
