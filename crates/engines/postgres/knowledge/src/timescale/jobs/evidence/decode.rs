//! Decode native scheduler points through the same narrow row port as the other declared reads.
use super::*;
use culprit_protocol::NativeRow;

fn text(row: &impl NativeRow, column: &str) -> Result<String> {
    optional_text(row, column)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
}

fn flag(row: &impl NativeRow, column: &str) -> Result<bool> {
    match row.value(column) {
        Some(Some("t" | "true" | "on" | "1")) => Ok(true),
        Some(Some("f" | "false" | "off" | "0")) => Ok(false),
        _ => Err(invalid()),
    }
}

fn unsigned_text(row: &impl NativeRow, column: &str) -> Result<Option<String>> {
    let value = optional_text(row, column)?;
    if value.as_deref().is_none_or(counter) { Ok(value) } else { Err(invalid()) }
}

fn optional_text(row: &impl NativeRow, column: &str) -> Result<Option<String>> {
    row.value(column).ok_or_else(invalid).map(|value| value.map(str::to_owned))
}
fn optional_flag(row: &impl NativeRow, column: &str) -> Result<Option<bool>> {
    match row.value(column) {
        Some(None) => Ok(None),
        Some(Some(_)) => flag(row, column).map(Some),
        None => Err(invalid()),
    }
}
fn timestamp(row: &impl NativeRow, column: &str) -> Result<Option<TimescaleJobTimestamp>> {
    Ok(optional_text(row, column)?.map(|value| match value.as_str() {
        "infinity" => TimescaleJobTimestamp::PositiveInfinity,
        "-infinity" => TimescaleJobTimestamp::NegativeInfinity,
        _ => TimescaleJobTimestamp::Finite { at: value },
    }))
}
fn procedure(row: &impl NativeRow, schema: &str, name: &str) -> Result<Option<TimescaleJobProcedure>> {
    match (optional_text(row, schema)?, optional_text(row, name)?) {
        (Some(schema), Some(name)) => Ok(Some(TimescaleJobProcedure { schema, name })),
        (None, None) => Ok(None),
        _ => Err(invalid()),
    }
}
pub fn state(row: &impl NativeRow, position: u32) -> Result<TimescaleJobState> {
    let statistics = if flag(row, "stats_present")? {
        Some(TimescaleJobStatistics {
            reported_job_state: optional_text(row, "stats_job_status")?.map(TimescaleReportedJobState::from_native),
            last_run_status: optional_text(row, "stats_last_run_status")?.map(TimescaleJobLastRun::from_native),
            last_run_started_at: timestamp(row, "stats_last_run_started_at")?,
            last_run_finished_at: timestamp(row, "stats_last_run_finished_at")?,
            last_successful_finish: timestamp(row, "stats_last_successful_finish")?,
            last_run_duration: optional_text(row, "stats_last_run_duration")?,
            next_start: timestamp(row, "stats_next_start")?,
            total_runs: unsigned_text(row, "stats_total_runs")?,
            total_successes: unsigned_text(row, "stats_total_successes")?,
            total_failures: unsigned_text(row, "stats_total_failures")?,
        })
    } else {
        None
    };
    let point = TimescaleJobState {
        position,
        observed_at: text(row, "observed_at")?,
        job_id: text(row, "job_id")?,
        procedure: TimescaleJobProcedure { schema: text(row, "proc_schema")?, name: text(row, "proc_name")? },
        owner: text(row, "owner")?,
        runs_shown: flag(row, "runs_shown")?,
        scheduled: flag(row, "scheduled")?,
        schedule_interval: text(row, "schedule_interval")?,
        max_runtime: text(row, "max_runtime")?,
        max_retries: text(row, "max_retries")?,
        retry_period: text(row, "retry_period")?,
        fixed_schedule: optional_flag(row, "fixed_schedule")?,
        configuration_check: procedure(row, "check_schema", "check_name")?,
        initial_start: timestamp(row, "initial_start")?,
        next_start: timestamp(row, "next_start")?,
        hypertable: procedure(row, "hypertable_schema", "hypertable_name")?,
        statistics,
    };
    if !point.is_valid() {
        return Err(invalid());
    }
    Ok(point)
}
pub fn run(row: &impl NativeRow, position: u32, origin: TimescaleJobProcedureOrigin) -> Result<TimescaleJobRun> {
    let point = TimescaleJobRun {
        position,
        observed_at: text(row, "observed_at")?,
        native_run_id: unsigned_text(row, "native_run_id")?,
        job_id: text(row, "job_id")?,
        procedure: procedure(row, "proc_schema", "proc_name")?
            .map(|label| TimescaleReportedJobProcedure { label, origin }),
        process_id: unsigned_text(row, "process_id")?,
        started_at: text(row, "started_at")?,
        finished_at: optional_text(row, "finished_at")?,
        succeeded: optional_flag(row, "succeeded")?,
        sql_state: optional_text(row, "sql_state")?,
    };
    if !point.is_valid() {
        return Err(invalid());
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Row(BTreeMap<&'static str, Option<&'static str>>);

    impl NativeRow for Row {
        fn value(&self, column: &str) -> Option<Option<&str>> {
            self.0.get(column).copied()
        }
    }

    #[test]
    fn native_run_distinguishes_null_an_unknown_column_and_a_noncanonical_id() {
        let mut row = Row(BTreeMap::from([
            ("observed_at", Some("2026-01-02T03:04:05Z")),
            ("native_run_id", None),
            ("job_id", Some("13")),
            ("proc_schema", None),
            ("proc_name", None),
            ("process_id", None),
            ("started_at", Some("2026-01-02T03:04:00Z")),
            ("finished_at", None),
            ("succeeded", None),
            ("sql_state", Some("53200")),
        ]));
        let point = run(&row, 1, TimescaleJobProcedureOrigin::Stored).unwrap();
        assert_eq!(point.native_run_id, None);
        assert_eq!(point.succeeded, None);
        assert_eq!(point.failure_kind(), None, "a condition without an outcome is not a failed run");
        let retained: TimescaleJobRun = serde_json::from_slice(&serde_json::to_vec(&point).unwrap()).unwrap();
        assert_eq!(retained, point);
        row.0.remove("native_run_id");
        assert!(run(&row, 1, TimescaleJobProcedureOrigin::Stored).is_err());
        row.0.insert("native_run_id", Some("0001"));
        assert!(run(&row, 1, TimescaleJobProcedureOrigin::Stored).is_err());
    }
}
