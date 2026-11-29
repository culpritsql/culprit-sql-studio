use super::*;

pub(super) fn samples(source: &CollectionDescription, row: &OperationalObservation) -> Vec<ReplicationGaugeSample> {
    match &row.fact {
        OperationalFact::MysqlGroupReplication(point)
            if point.fits_source(source)
                && row.source == point.source()
                && point.key().as_ref().ok() == Some(&row.key) =>
        {
            let MysqlGroupReplicationPoint::Statistics(stats) = point.as_ref() else { return vec![] };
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
        OperationalFact::MariadbGalera(point)
            if point.fits_source(source)
                && row.source == point.source()
                && point.key().as_ref().ok() == Some(&row.key)
                && point.ready == Some(true)
                && point.connected == Some(true)
                && point.component_status.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("Primary"))
                && point.local_state.as_deref() == Some("4") =>
        {
            let (Some(node), Some(cluster)) = (&point.node_uuid, &point.cluster_state_uuid) else { return vec![] };
            if ![node, cluster].iter().all(|id| {
                super::super::replication::native_guid(id) && id.as_str() != "00000000-0000-0000-0000-000000000000"
            }) {
                return vec![];
            }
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
