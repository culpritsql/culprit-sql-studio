//! Interpret the clocks, status and stored step name of an original SQL Agent history row.
use super::MssqlAgentHistory;
use chrono::{NaiveDate, NaiveTime};
use culprit_model::{JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, t};

impl MssqlAgentHistory {
    pub fn execution_status(&self) -> JobExecutionStatus {
        match self.run_status {
            0 => JobExecutionStatus::Failed,
            1 => JobExecutionStatus::Succeeded,
            2 => JobExecutionStatus::Retry,
            3 => JobExecutionStatus::Cancelled,
            4 => JobExecutionStatus::InProgress,
            _ => JobExecutionStatus::Unknown,
        }
    }

    pub fn history_explanation(&self) -> String {
        match self.execution_status() {
            JobExecutionStatus::Failed => t!("view.mssql_agent_jobs.history.failed"),
            JobExecutionStatus::Succeeded => t!("view.mssql_agent_jobs.history.succeeded"),
            JobExecutionStatus::Retry => t!("view.mssql_agent_jobs.history.retry"),
            JobExecutionStatus::Cancelled => t!("view.mssql_agent_jobs.history.cancelled"),
            JobExecutionStatus::InProgress => t!("view.mssql_agent_jobs.history.in_progress"),
            JobExecutionStatus::Unknown => t!("view.mssql_agent_jobs.history.unknown"),
        }
    }

    pub fn execution_label(&self) -> Option<JobExecutionLabel> {
        self.stored_step_name
            .as_ref()
            .map(|name| JobExecutionLabel { text: name.clone(), origin: JobExecutionLabelOrigin::Stored })
    }

    pub fn local_start(&self) -> Option<String> {
        let date = self.run_date.parse::<u32>().ok()?;
        let time = self.run_time.parse::<u32>().ok()?;
        let day = NaiveDate::from_ymd_opt((date / 10000).try_into().ok()?, date / 100 % 100, date % 100)?;
        let time = NaiveTime::from_hms_opt(time / 10000, time / 100 % 100, time % 100)?;
        Some(day.and_time(time).format("%Y-%m-%dT%H:%M:%S").to_string())
    }
    pub fn duration_seconds(&self) -> Option<String> {
        self.elapsed_seconds().map(|seconds| seconds.to_string())
    }

    pub(super) fn elapsed_seconds(&self) -> Option<u64> {
        let raw = self.run_duration.parse::<u64>().ok()?;
        raw.checked_div(10000)?
            .checked_mul(3600)?
            .checked_add((raw / 100 % 100).checked_mul(60)?)?
            .checked_add(raw % 100)
    }
}
