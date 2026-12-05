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
    if !super::postgres::row_within_snapshot_bounds(source, text("observed_at")) {
        return None;
    }
    let (metric, binding, subject, value) = match (source.source.as_str(), row.source.as_str()) {
        ("postgres-replication", "pg_replication_slots")
            if text("kind") == Some("slot") && data.identity.id == row.source =>
        {
            let slot = point.slot_name.as_deref()?;
            if text("slot_name") != Some(slot) || data.identity.qualifiers.get("native_id")?.as_str() != slot {
                return None;
            }
            let binding = slot_binding(point, slot)?;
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
        (
            culprit_mysql_knowledge::replication_trends::CHANNEL_CAPTURE,
            culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE,
        ) => {
            return culprit_mysql_knowledge::replication_trends::channel_lag(data).map(ReplicationGaugeSample::from);
        }
        _ => return None,
    };
    Some(ReplicationGaugeSample::new(metric, &binding, subject, value))
}

/// The WAL restart position moves as a consumer catches up. A qualified live sender can identify that
/// consumer through the movement. Without a sender generation, compare only the same retained position.
fn slot_binding(point: &NativeReplicationSample, slot: &str) -> Option<NativeIdentity> {
    let data = &point.measurements;
    let property = |name: &str| data.properties.get(name).map(String::as_str);
    let mut binding = NativeIdentity::new(slot).qualified("type", property("slot_type")?);
    let retained = property("restart_lsn")?;
    if let Some(session) = &point.session {
        if property("active") != Some("true")
            || property("active_pid") != Some(session.id.as_str())
            || property("backend_start") != Some(session.generation.as_str())
            || data.identity.qualifiers.get("backend_start") != Some(&session.generation)
            || canonical_time(&session.generation).is_err()
        {
            return None;
        }
        binding = binding.qualified("pid", &session.id).qualified("backend_start", &session.generation);
    } else {
        binding = binding.qualified("restart_lsn", retained);
    }
    Some(binding)
}
