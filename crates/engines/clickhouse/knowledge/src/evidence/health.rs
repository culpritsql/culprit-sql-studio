//! Closed UTC minutes use native clocks. The database is the connection used to observe a node.
use super::*;

pub(crate) fn closed_minute(seconds: i64) -> bool {
    seconds > 0 && seconds % 60 == 0 && DateTime::<Utc>::from_timestamp(seconds, 0).is_some()
}

impl ClickHousePartsMinute {
    pub fn summary(&self) -> String {
        self.summary_message().render()
    }

    pub(crate) fn summary_message(&self) -> culprit_model::i18n::Message {
        use culprit_model::i18n::MessageValue;
        let time = DateTime::<Utc>::from_timestamp(self.minute, 0).map(|at| at.to_rfc3339()).unwrap_or_default();
        culprit_model::message!(
            "provider.clickhouse.part_flow",
            table = super::table_argument(&self.table),
            at = MessageValue::Timestamp(time),
            created = self.new_parts,
            inserted = MessageValue::Count(self.inserted_rows as f64),
            merged = self.merged_parts,
            inputs = self.merge_input_parts
        )
    }
}

pub(crate) fn minute_precedes_capture(minute: i64, observed_from: &str) -> bool {
    let Ok(start) = culprit_model::parse_utc_instant(observed_from) else { return false };
    let closed = start.timestamp().div_euclid(60) * 60;
    (closed - 3600..closed).contains(&minute)
}
