use super::{
    ClickHouseAcquisition, CollectionStop, PostgresScanBindings, ResolvedServer, SnapshotAcquisition, SnapshotDraft,
};
use crate::ResolvedSnapshot;
use crate::engine_ids;
use crate::facts::clickhouse::observations;
use culprit_model::{DatabaseLocation, snapshot::SnapshotBase};

fn clickhouse_demo() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap()
}

#[test]
fn sql_server_pair_preserves_snapshot_and_disclosure_and_refuses_a_foreign_source() {
    let original: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let pair = original.checked_pair().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let wrong = roster.require(&engine_ids::SQLITE).unwrap();
    assert!(SnapshotAcquisition::from_mssql(pair.clone()).unwrap().compose(wrong, &roster).is_err());
    let acquired = SnapshotAcquisition::from_mssql(pair).unwrap().compose(owner, &roster).unwrap();
    assert_eq!(serde_json::to_vec(&acquired).unwrap(), serde_json::to_vec(&original).unwrap());

    let redact = |snapshot| {
        let opened = ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
        serde_json::to_vec(&crate::redact::redact_snapshot_in(&opened).unwrap()).unwrap()
    };
    assert_eq!(redact(&acquired), redact(&original));

    let mut mixed = original;
    mixed.observations.push(clickhouse_demo().observations.remove(0));
    let error = SnapshotAcquisition::from_mssql(mixed.checked_pair().unwrap()).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[test]
fn typed_clickhouse_acquisition_keeps_the_scan_wire_and_checks_the_host_owner() {
    let mut draft = clickhouse_demo();
    let query = &mut draft.workload.as_mut().unwrap().queries[0];
    query.costs.as_mut().unwrap().clickhouse =
        Some(Box::new(crate::telemetry::ClickHouseQueryResources { bytes_read: 4_096, ..Default::default() }));
    let expected = serde_json::to_value(&draft).unwrap();
    let sealed = || {
        let points = observations(&draft).cloned().collect();
        let checked = draft.checked_pair().unwrap();
        let mut fields = checked.base().clone().into_fields();
        let workload = fields.workload.take().map(|workload| {
            let resources = checked
                .native()
                .workload
                .queries
                .iter()
                .filter_map(|(&position, native)| {
                    let costs = native.costs.as_ref()?.clickhouse.as_deref()?;
                    Some((workload.queries[position].id.clone(), costs.clone()))
                })
                .collect();
            culprit_clickhouse_knowledge::evidence::CapturedWorkload { workload, resources }
        });
        let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
        SnapshotAcquisition::from_clickhouse(ClickHouseAcquisition::new(base, workload, points).unwrap())
    };
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
    let other = roster.require(&engine_ids::SQLITE).unwrap();
    let error = sealed().compose(other, &roster).unwrap_err();
    assert_eq!(error.message_source(), ResolvedServer::open(&draft.server, other).err().unwrap().message_source());
    let reopened = sealed().compose(owner, &roster).unwrap();
    assert_eq!(serde_json::to_value(&reopened).unwrap(), expected);
    assert!(SnapshotAcquisition::from_snapshot(draft).is_err());
}

#[test]
fn clickhouse_acquisition_refuses_another_node_of_the_same_database() {
    let draft = clickhouse_demo();
    let points = observations(&draft).cloned().collect();
    let mut fields = draft.checked_pair().unwrap().base().clone().into_fields();
    fields.workload = None;
    let DatabaseLocation::Server { instance, .. } = &mut fields.identity.as_mut().unwrap().location else {
        panic!("expected a server identity");
    };
    *instance = Some("different-node".into());
    let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
    let error = ClickHouseAcquisition::new(base, None, points).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}

#[test]
fn yugabyte_scan_binds_docdb_storage_to_the_original_catalog_slot() {
    use culprit_model::catalog::TableStorage;
    use culprit_protocol::NativeRow;
    use culprit_yugabyte_knowledge::{
        catalog_scan::apply_storage,
        scan::{ScanFacts, YugabyteAcquisition},
    };

    #[derive(Clone, Copy)]
    struct Row<'a>(&'a [(&'a str, &'a str)]);
    impl NativeRow for Row<'_> {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(key, _)| *key == name).map(|(_, value)| Some(*value))
        }
    }

    let draft: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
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
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    let reopened = SnapshotAcquisition::from_yugabyte(input(false), None, options)
        .unwrap()
        .compose(roster.require(&engine_ids::YUGABYTE).unwrap(), &roster)
        .unwrap();
    let storage = reopened.tables[0].storage.as_ref().unwrap().docdb.as_ref().unwrap();
    assert!(storage.colocated);
    assert_eq!(storage.tablets, Some(3));
    assert_eq!(storage.hash_key_columns, None);
    assert!(
        SnapshotAcquisition::from_yugabyte(input(true), None, options)
            .unwrap()
            .compose(roster.require(&engine_ids::YUGABYTE).unwrap(), &roster)
            .is_err()
    );
}

#[test]
fn postgres_acquisition_keeps_native_scan_order_and_checks_the_owner() {
    use culprit_postgres_knowledge::{
        maintenance::FreezeAge,
        scan::{PostgresAcquisition, ScanOperations},
    };
    let fixture: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    let mut fields = fixture.checked_pair().unwrap().base().clone().into_fields();
    fields.workload = None;
    let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
    let input = || {
        PostgresAcquisition::new(
            base.clone(),
            Default::default(),
            None,
            ScanOperations {
                freeze_ages: vec![FreezeAge { subject: "synthetic".into(), age: 100.0, freeze_max_age: Some(1000.0) }],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let acquire = || {
        SnapshotAcquisition::from_postgres(
            input(),
            PostgresScanBindings { workload: None, pressure: None, posture: None, jobs: None },
            &crate::SnapshotOptions::default(),
        )
        .unwrap()
    };
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let admitted = acquire().compose(roster.require(&engine_ids::POSTGRES).unwrap(), &roster).unwrap();
    assert_eq!(
        admitted.observations.iter().map(|observation| observation.source.as_str()).collect::<Vec<_>>(),
        [crate::source_id::INDEXES, crate::source_id::MULTIXACTS]
    );
    assert_eq!(crate::facts::postgres::multixacts(&admitted).next().unwrap().subject, "synthetic");
    let other = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    assert!(acquire().compose(other.require(&engine_ids::YUGABYTE).unwrap(), &other).is_err());
}

#[test]
fn portable_input_cannot_smuggle_another_engines_native_observation() {
    let mut draft: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    draft.observations.push(clickhouse_demo().observations.remove(0));
    assert!(draft.checked_pair().is_ok(), "an archived value may name multiple independently admitted owners");
    let error = SnapshotAcquisition::from_snapshot(draft).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[test]
fn an_attached_plan_is_opened_under_its_own_admitted_owner() {
    let mut draft: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    let portable = crate::plan::plan_fixture(engine_ids::MSSQL);
    let root_id = portable.root.id;
    let plan = crate::Plan::from_parts(
        portable,
        Some(crate::AnyNativePlan::Mssql(Box::new(crate::MssqlPlanFacts {
            page_server_io: std::collections::BTreeMap::from([(
                root_id,
                crate::PlanPageServerIo {
                    threads_observed: 1,
                    reads: Some("1".into()),
                    read_aheads: Some("0".into()),
                    lob_reads: Some("0".into()),
                    lob_read_aheads: Some("0".into()),
                    issues: vec![],
                },
            )]),
            ..Default::default()
        }))),
    )
    .unwrap();
    draft.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
    let acquire = || {
        let checked = draft.checked_pair().unwrap();
        let mut fields = checked.base().fields().clone();
        fields.workload = None;
        let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
        let input = culprit_postgres_knowledge::scan::PostgresAcquisition::new(
            base,
            Default::default(),
            None,
            Default::default(),
        )
        .unwrap();
        SnapshotAcquisition::from_postgres(
            input,
            PostgresScanBindings { workload: draft.workload.clone(), pressure: None, posture: None, jobs: None },
            &crate::SnapshotOptions::default(),
        )
        .unwrap()
    };
    let excluding = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let accepting = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES, engine_ids::MSSQL]).unwrap();
    let error = acquire().compose(excluding.require(&engine_ids::POSTGRES).unwrap(), &excluding).unwrap_err();
    assert_eq!(error.message, excluding.require(&engine_ids::MSSQL).unwrap_err().message);
    let composed = acquire().compose(accepting.require(&engine_ids::POSTGRES).unwrap(), &accepting).unwrap();
    assert_eq!(composed.queries()[0].plan.as_ref().unwrap().encode_wire().unwrap(), plan.encode_wire().unwrap());
}
