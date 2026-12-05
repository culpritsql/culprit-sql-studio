use super::*;

pub(super) fn samples(source: &CollectionDescription, row: &crate::Observation) -> Vec<ReplicationGaugeSample> {
    match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            crate::facts::MysqlFact::MysqlGroupReplication(point),
        )) => {
            let Some(stats) = group_statistics(source, row, point) else { return vec![] };
            let Some(view) = stats.view_id.as_deref().filter(|v| !v.is_empty()) else { return vec![] };
            let binding = NativeIdentity::new(&stats.member_id)
                .qualified("group", &stats.group_id)
                .qualified("channel", &stats.channel)
                .qualified("view", view);
            gauges(
                &binding,
                &stats.member_id,
                [
                    (ReplicationGauge::CertificationQueue, &stats.certification_queue),
                    (ReplicationGauge::ApplierQueue, &stats.applier_queue),
                ],
            )
        }
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MariadbGalera(
            point,
        ))) => {
            let Some((node, cluster)) = galera_member(source, row, point) else { return vec![] };
            let binding = NativeIdentity::new(node).qualified("cluster", cluster);
            gauges(
                &binding,
                node,
                [
                    (ReplicationGauge::GaleraReceiveQueue, &point.receive_queue),
                    (ReplicationGauge::GaleraSendQueue, &point.send_queue),
                ],
            )
        }
        _ => vec![],
    }
}

fn gauges(
    binding: &NativeIdentity,
    subject: &str,
    counters: [(ReplicationGauge, &Option<String>); 2],
) -> Vec<ReplicationGaugeSample> {
    counters
        .into_iter()
        .filter_map(|(gauge, text)| {
            let value = text.as_deref()?.parse::<u64>().ok()?;
            Some(ReplicationGaugeSample::new(gauge, binding, subject, value))
        })
        .collect()
}

pub(super) fn group_statistics<'a>(
    source: &CollectionDescription,
    row: &crate::Observation,
    point: &'a MysqlGroupReplicationPoint,
) -> Option<&'a MysqlGroupStatistics> {
    let MysqlGroupReplicationPoint::Statistics(stats) = point else { return None };
    (crate::telemetry::group_point_fits_source(point, source)
        && row.source == point.source()
        && point.key().as_ref().ok() == Some(&row.key))
    .then_some(stats)
}

pub(in crate::telemetry::replication_trends) fn member_guid(id: &str) -> bool {
    crate::telemetry::replication::native_guid(id) && id != "00000000-0000-0000-0000-000000000000"
}

pub(super) fn galera_member<'a>(
    source: &CollectionDescription,
    row: &crate::Observation,
    point: &'a MariadbGaleraPoint,
) -> Option<(&'a str, &'a str)> {
    if !crate::telemetry::galera_point_fits_source(point, source)
        || row.source != point.source()
        || point.key().as_ref().ok() != Some(&row.key)
        || point.ready != Some(true)
        || point.connected != Some(true)
        || !point.component_status.as_deref().is_some_and(|state| state.eq_ignore_ascii_case("Primary"))
        || point.local_state.as_deref() != Some("4")
    {
        return None;
    }
    let node = point.node_uuid.as_deref()?;
    let cluster = point.cluster_state_uuid.as_deref()?;
    (member_guid(node) && member_guid(cluster)).then_some((node, cluster))
}
