//! Database time per bucket from Query Store's runtime-stats intervals, for the whole workload and its heaviest queries.

use std::collections::HashMap;

use culprit_model::workload::{QueryTrend, Timeline, TimelineSource};

use crate::row::optional_nonnegative_number;

/// Enough points for a readable chart and a small report: a day in 15-minute buckets, a week in 2-hour ones.
const MAX_BUCKETS: f64 = 120.0;
const BUCKET_MINUTES: [u32; 10] = [15, 30, 60, 120, 180, 240, 360, 480, 720, 1440];

/// The smallest bucket that is at least one Query Store interval wide and keeps the window under [`MAX_BUCKETS`].
pub fn bucket_minutes(history_hours: f64, interval_minutes: u32) -> u32 {
    let minutes = history_hours.max(0.0) * 60.0;
    BUCKET_MINUTES
        .into_iter()
        .find(|&b| b >= interval_minutes && minutes / f64::from(b) <= MAX_BUCKETS)
        .unwrap_or_else(|| interval_minutes.max(1440))
}

/// The workload timeline plus a trend for each of `query_ids`, aligned to the same buckets.
pub async fn collect<R: crate::session::SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    window_minutes: u32,
    history_hours: f64,
    window_end: Option<&str>,
    query_ids: &[String],
) -> culprit_model::Result<Option<(Timeline, HashMap<String, QueryTrend>)>> {
    let interval = match reader.series_interval().await {
        Ok(minutes) => minutes,
        Err(error) if crate::session::stops_remaining_reads(&error) => return Err(error),
        Err(_) => 60,
    };
    let minutes = bucket_minutes(history_hours.min(f64::from(window_minutes) / 60.0), interval);
    let (total_rows, query_rows) = reader.series_rows(window_minutes, minutes, query_ids).await?;
    let mut totals = Vec::new();
    for row in &total_rows {
        let Some(bucket) = row.f64("bucket") else { continue };
        totals.push((
            bucket as i64,
            optional_nonnegative_number(row, "total_ms")?,
            optional_nonnegative_number(row, "executions")?,
        ));
    }
    let (Some(first), Some(last)) = (totals.iter().map(|t| t.0).min(), totals.iter().map(|t| t.0).max()) else {
        return Ok(None);
    };
    let len = (last - first + 1) as usize;
    let mut timeline = Timeline {
        source: TimelineSource::IntervalHistory,
        starts: (first..=last).map(|b| iso_minutes(b * i64::from(minutes))).collect(),
        end: window_end.map(str::to_string).unwrap_or_else(|| iso_minutes((last + 1) * i64::from(minutes))),
        time_ms: vec![None; len],
        executions: vec![None; len],
        unknown: None,
    };
    for (bucket, time, runs) in totals {
        let i = (bucket - first) as usize;
        timeline.time_ms[i] = time.map(round);
        timeline.executions[i] = runs.map(f64::round);
    }

    // An absent query row can establish zero only for a bucket component the same read measured.
    let empty_trend = QueryTrend {
        time_ms: timeline.time_ms.iter().map(|time| time.map(|_| 0.0)).collect(),
        executions: timeline.executions.iter().map(|runs| runs.map(|_| 0.0)).collect(),
        ..Default::default()
    };
    let mut trends: HashMap<String, QueryTrend> =
        query_ids.iter().map(|id| (id.clone(), empty_trend.clone())).collect();
    for r in query_rows {
        let Some(bucket) = r.f64("bucket").map(|b| b as i64) else { continue };
        let Some(trend) = trends.get_mut(&r.string("query_id")) else { continue };
        if bucket < first || bucket > last {
            continue;
        }
        let i = (bucket - first) as usize;
        trend.time_ms[i] = optional_nonnegative_number(&r, "total_ms")?.map(round);
        trend.executions[i] = optional_nonnegative_number(&r, "executions")?.map(f64::round);
    }
    Ok(Some((timeline, trends)))
}

/// Milliseconds to two decimals: enough for a chart, and it keeps the report small.
fn round(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

fn iso_minutes(minutes_since_epoch: i64) -> String {
    chrono::DateTime::from_timestamp(minutes_since_epoch * 60, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_fit_the_window() {
        assert_eq!(bucket_minutes(5.0, 15), 15);
        assert_eq!(bucket_minutes(5.0, 60), 60);
        assert_eq!(bucket_minutes(24.0, 60), 60);
        assert_eq!(bucket_minutes(24.0 * 7.0, 60), 120);
        assert_eq!(bucket_minutes(24.0 * 30.0, 60), 360);
        assert_eq!(bucket_minutes(24.0 * 30.0, 1440), 1440);
        assert_eq!(bucket_minutes(24.0 * 400.0, 60), 1440);
    }

    #[test]
    fn bucket_starts_are_utc_iso() {
        assert_eq!(iso_minutes(29_000_000), "2025-02-19T21:20:00Z");
    }
}
