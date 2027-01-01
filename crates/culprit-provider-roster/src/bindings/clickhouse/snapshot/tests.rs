use super::{bind, observations};
use culprit_clickhouse_knowledge::evidence::{ClickHouseAcquisition, ClickHouseQueryResources};
use culprit_core::SnapshotDraft;
use culprit_model::{DatabaseLocation, ResolvedServer, error_detail::CollectionStop, snapshot::SnapshotBase};
use culprit_portable_roster::engine_ids;
use culprit_protocol::own_rows::Lends;

fn clickhouse_demo() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap()
}

#[test]
fn typed_clickhouse_acquisition_keeps_the_scan_wire_and_checks_the_host_owner() {
    let mut draft = clickhouse_demo();
    let query = &mut draft.workload.as_mut().unwrap().queries[0];
    query.costs.as_mut().unwrap().native = Some(culprit_core::NativeQueryCosts::Clickhouse(Box::new(
        culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources { bytes_read: 4_096, ..Default::default() },
    )));
    let expected = serde_json::to_value(&draft).unwrap();
    let sealed = || {
        let points = observations(&draft).map(|point| point.clone().in_a_scan(None).unwrap()).collect();
        let checked = draft.checked_pair().unwrap();
        let mut fields = checked.base().clone().into_fields();
        let workload = fields.workload.take().map(|workload| {
            let resources = checked
                .native()
                .workload
                .queries
                .iter()
                .filter_map(|(&position, native)| {
                    let costs: &ClickHouseQueryResources = native.costs.as_ref()?.lend()?;
                    Some((workload.queries[position].id.clone(), costs.clone()))
                })
                .collect();
            culprit_clickhouse_knowledge::evidence::CapturedWorkload { workload, resources }
        });
        let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
        bind(ClickHouseAcquisition::new(base, workload, points).unwrap()).unwrap()
    };
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
    let other = roster.require(&engine_ids::SQLITE).unwrap();
    let error = sealed().compose(other, &roster).unwrap_err();
    assert_eq!(error.message_source(), ResolvedServer::open(&draft.server, other).err().unwrap().message_source());
    let reopened = sealed().compose(owner, &roster).unwrap();
    assert_eq!(serde_json::to_value(&reopened).unwrap(), expected);
}

#[test]
fn clickhouse_acquisition_refuses_another_node_of_the_same_database() {
    let draft = clickhouse_demo();
    let points = observations(&draft).map(|point| point.clone().in_a_scan(None).unwrap()).collect();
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
