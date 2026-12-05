use culprit_check_kit::replication::{ChannelMeasurement, ChannelObservation, ChannelReading, ChannelTrend};
use culprit_model::{NativeIdentity, measurement::CounterUnit};

pub const CHANNEL_TREND: ChannelTrend = ChannelTrend { source: "mysql-replication-channels", project };

fn project(row: &ChannelObservation<'_>) -> Option<ChannelReading> {
    if row.source != super::CHANNEL_ROW {
        return None;
    }
    let channel = row.property("channel")?;
    if *row.identity != NativeIdentity::new(serde_json::to_string(channel).ok()?)
        || !["io_running", "sql_running"]
            .iter()
            .all(|key| row.property(key).is_some_and(|v| v.eq_ignore_ascii_case("yes")))
        || (row.gauge)("configured-delay", CounterUnit::Seconds, &["sql_delay"])? != 0
    {
        return None;
    }
    let server_id = (row.gauge)("source-server-id", CounterUnit::Count, &["source_server_id", "master_server_id"])?;
    if server_id == 0 {
        return None;
    }
    let mut binding = row
        .identity
        .clone()
        .qualified("source_id", server_id.to_string())
        .qualified("host", row.property("source_host")?)
        .qualified(
            "port",
            (row.gauge)("source-port", CounterUnit::Count, &["source_port", "master_port"])?.to_string(),
        );
    if let Some(uuid) = row.property("source_uuid") {
        binding = binding.qualified("uuid", uuid);
    }
    let value = (row.gauge)("lag-seconds", CounterUnit::Seconds, &["seconds_behind_source", "seconds_behind_master"])?;
    Some(ChannelReading { binding, subject: channel.to_owned(), measurement: ChannelMeasurement::LagSeconds(value) })
}
