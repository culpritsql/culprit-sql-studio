use culprit_check_kit::replication::{ChannelMeasurement, ChannelObservation, ChannelReading, ChannelTrend};
use culprit_model::{NativeIdentity, measurement::CounterUnit};

pub const CHANNEL_TREND: ChannelTrend = ChannelTrend { source: super::SOURCE, project };

fn project(row: &ChannelObservation<'_>) -> Option<ChannelReading> {
    if !row.bounds.as_ref()?.contains(row.property("observed_at")?) {
        return None;
    }
    let (binding, subject, measurement) = match row.source {
        "pg_replication_slots" if row.property("kind") == Some("slot") && row.identity.id == row.source => {
            let slot = row.slot?;
            if row.property("slot_name") != Some(slot) || row.identity.qualifiers.get("native_id")?.as_str() != slot {
                return None;
            }
            let binding = slot_binding(row, slot)?;
            (binding, slot, ChannelMeasurement::RetainedWalBytes((row.gauge)("kept", CounterUnit::Bytes, &["kept"])?))
        }
        "pg_stat_replication" if row.identity.id == row.source && row.property("state") == Some("streaming") => {
            let generation = row.identity.qualifiers.get("backend_start")?;
            if row.property("backend_start") != Some(generation) {
                return None;
            }
            let actor = row.identity.qualifiers.get("native_id")?;
            (
                row.identity.clone(),
                actor.as_str(),
                ChannelMeasurement::SenderReplayBytes((row.gauge)("behind", CounterUnit::Bytes, &["behind"])?),
            )
        }
        _ => return None,
    };
    Some(ChannelReading { binding, subject: subject.to_owned(), measurement })
}

/// The WAL restart position moves as a consumer catches up. A qualified live sender can identify that
/// consumer through the movement. Without a sender generation, compare only the same retained position.
fn slot_binding(row: &ChannelObservation<'_>, slot: &str) -> Option<NativeIdentity> {
    let mut binding = NativeIdentity::new(slot).qualified("type", row.property("slot_type")?);
    let retained = row.property("restart_lsn")?;
    if let Some(session) = row.session {
        if row.property("active") != Some("true")
            || row.property("active_pid") != Some(session.id.as_str())
            || row.property("backend_start") != Some(session.generation.as_str())
            || row.identity.qualifiers.get("backend_start") != Some(&session.generation)
            || culprit_model::time::canonical_time(&session.generation).is_err()
        {
            return None;
        }
        binding = binding.qualified("pid", &session.id).qualified("backend_start", &session.generation);
    } else {
        binding = binding.qualified("restart_lsn", retained);
    }
    Some(binding)
}
