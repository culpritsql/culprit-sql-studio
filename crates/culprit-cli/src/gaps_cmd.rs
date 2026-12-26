use crate::output::{Format, Out};
use clap::Args;
use culprit_model::{Result, t};
use culprit_native_collector::collector::fleet::recorded_gaps;
use culprit_protocol::{FleetGap, FleetGapReason, TelemetryRange};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct GapsArgs {
    #[arg(long,help=t!("fleet.gaps.state"))]
    state: PathBuf,
    #[arg(long,value_name="CURSOR",help=t!("fleet.gaps.after"))]
    after: Option<String>,
    #[arg(long,default_value_t=50,value_parser=clap::value_parser!(u32).range(1..=500),help=t!("fleet.gaps.limit"))]
    limit: u32,
}

/// Only the collector's own files are read, so it can go on beside this command.
pub(crate) fn run(args: &GapsArgs, out: &Out) -> Result<u8> {
    let page = recorded_gaps(&args.state, args.after.as_deref(), args.limit)?;
    if out.format() == Format::Json {
        out.value(&serde_json::json!(page));
        return Ok(0);
    }
    if page.gaps.is_empty() {
        out.done(&t!("fleet.gaps.none"));
    }
    for gap in &page.gaps {
        out.done(&line(gap));
    }
    if page.more {
        out.done(&t!("fleet.gaps.more", cursor = page.cursor));
    }
    Ok(0)
}

fn line(gap: &FleetGap) -> String {
    let (from, until) = match &gap.range {
        TelemetryRange::TimeWindow { from, until } => (from, until),
        TelemetryRange::NativeInterval { interval } => (&interval.from, &interval.until),
        // Neither names a time, so the record's own time has to do.
        TelemetryRange::Current | TelemetryRange::Focused { .. } => (&gap.recorded_at, &gap.recorded_at),
    };
    let reason = match gap.reason {
        FleetGapReason::BackfillLimit => "limit",
        FleetGapReason::NativeRetention => "retention",
        FleetGapReason::ReadFailed => "failed",
        FleetGapReason::NotRecorded => "not_recorded",
        FleetGapReason::NoInterval => "no_interval",
    };
    t!(
        "fleet.gaps.line",
        connection = &gap.connection,
        schedule = &gap.schedule,
        from = from,
        until = until,
        reason = reason
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_names_its_connection_schedule_time_and_cause() {
        let gap = |reason| FleetGap {
            id: "1".into(),
            target: "database".into(),
            connection: "shop".into(),
            schedule: "history".into(),
            range: TelemetryRange::TimeWindow {
                from: "2026-12-01T09:00:00+00:00".into(),
                until: "2026-12-01T18:00:00+00:00".into(),
            },
            reason,
            recorded_at: "2026-12-02T18:00:00+00:00".into(),
            capture: None,
        };
        assert_eq!(
            line(&gap(FleetGapReason::BackfillLimit)),
            "shop (history) is missing data from 2026-12-01T09:00:00+00:00 to 2026-12-01T18:00:00+00:00. The collector \
             doesn't go back that far."
        );
        assert_eq!(
            line(&gap(FleetGapReason::NativeRetention)),
            "shop (history) is missing data from 2026-12-01T09:00:00+00:00 to 2026-12-01T18:00:00+00:00. The database \
             no longer had it."
        );
        assert_eq!(
            line(&gap(FleetGapReason::ReadFailed)),
            "shop (history) is missing data from 2026-12-01T09:00:00+00:00 to 2026-12-01T18:00:00+00:00. Every try to \
             read it failed."
        );
        assert_eq!(
            line(&gap(FleetGapReason::NotRecorded)),
            "shop (history) is missing data from 2026-12-01T09:00:00+00:00 to 2026-12-01T18:00:00+00:00. The database \
             didn't record anything then."
        );
        assert_eq!(
            line(&gap(FleetGapReason::NoInterval)),
            "shop (history) is missing data from 2026-12-01T09:00:00+00:00 to 2026-12-01T18:00:00+00:00. The database \
             has no record of that time, and Culprit doesn't know why."
        );
    }
}
