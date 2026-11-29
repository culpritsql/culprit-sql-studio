use super::*;

pub(super) fn sample(source: &CollectionDescription, row: &ReplicationObservation) -> Option<ReplicationGaugeSample> {
    let ReplicationFact::Native(point) = &row.fact else { return None };
    let data = &point.measurements;
    if data.scope != crate::MeasurementScope::Server {
        return None;
    }
    let text = |key: &str| data.properties.get(key).map(String::as_str);
    let gauge = |key: &str, unit, names: &[&str]| {
        data.counters
            .iter()
            .find(|value| {
                value.key == key
                    && value.native_object == row.source
                    && names.contains(&value.native_name.as_str())
                    && value.unit == unit
                    && value.nature == CounterNature::Gauge
                    && value.scope == data.scope
            })?
            .value
            .integer()
    };
    if source.target.engine() == crate::Engine::Postgres {
        let header = source.observation.snapshot()?;
        if !ObservationBounds::new(&header.observed_from, &header.observed_until)?.contains(text("observed_at")?) {
            return None;
        }
    }
    let (metric, binding, subject, value) = match (source.source.as_str(), row.source.as_str()) {
        ("postgres-replication", "pg_replication_slots")
            if text("kind") == Some("slot") && data.identity.id == row.source =>
        {
            let slot = point.slot_name.as_deref()?;
            if text("slot_name") != Some(slot) || data.identity.qualifiers.get("native_id")?.as_str() != slot {
                return None;
            }
            let binding = NativeIdentity::new(slot)
                .qualified("type", text("slot_type")?)
                .qualified("restart_lsn", text("restart_lsn")?);
            (ReplicationGauge::RetainedWal, binding, slot, gauge("kept", CounterUnit::Bytes, &["kept"])?)
        }
        ("postgres-replication", "pg_stat_replication")
            if data.identity.id == row.source && text("state") == Some("streaming") =>
        {
            let generation = data.identity.qualifiers.get("backend_start")?;
            if text("backend_start") != Some(generation) {
                return None;
            }
            let actor = data.identity.qualifiers.get("native_id")?;
            (
                ReplicationGauge::SenderReplayBytes,
                data.identity.clone(),
                actor.as_str(),
                gauge("behind", CounterUnit::Bytes, &["behind"])?,
            )
        }
        ("mysql-replication-channels", "replication-channels") => {
            let channel = text("channel")?;
            if data.identity != NativeIdentity::new(serde_json::to_string(channel).ok()?)
                || !["io_running", "sql_running"]
                    .iter()
                    .all(|key| text(key).is_some_and(|v| v.eq_ignore_ascii_case("yes")))
                || gauge("configured-delay", CounterUnit::Seconds, &["sql_delay"])? != 0
            {
                return None;
            }
            let server_id = gauge("source-server-id", CounterUnit::Count, &["source_server_id", "master_server_id"])?;
            if server_id == 0 {
                return None;
            }
            let mut binding = data
                .identity
                .clone()
                .qualified("source_id", server_id.to_string())
                .qualified("host", text("source_host")?)
                .qualified(
                    "port",
                    gauge("source-port", CounterUnit::Count, &["source_port", "master_port"])?.to_string(),
                );
            if let Some(uuid) = text("source_uuid") {
                binding = binding.qualified("uuid", uuid);
            }
            let value =
                gauge("lag-seconds", CounterUnit::Seconds, &["seconds_behind_source", "seconds_behind_master"])?;
            (ReplicationGauge::ChannelLag, binding, channel, value)
        }
        _ => return None,
    };
    Some(ReplicationGaugeSample::new(metric, &binding, subject, value))
}
