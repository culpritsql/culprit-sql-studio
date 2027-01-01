//! Interpret the clocks, status and stored step name of an original SQL Agent history row.
use super::MssqlAgentHistory;
use chrono::{NaiveDate, NaiveDateTime};
use culprit_model::{JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, i18n::Message, message};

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

    pub fn history_explanation(&self) -> Message {
        match self.execution_status() {
            JobExecutionStatus::Failed => message!("view.mssql_agent_jobs.history.failed"),
            JobExecutionStatus::Succeeded => message!("view.mssql_agent_jobs.history.succeeded"),
            JobExecutionStatus::Retry => message!("view.mssql_agent_jobs.history.retry"),
            JobExecutionStatus::Cancelled => message!("view.mssql_agent_jobs.history.cancelled"),
            JobExecutionStatus::InProgress => message!("view.mssql_agent_jobs.history.in_progress"),
            JobExecutionStatus::Unknown => message!("view.mssql_agent_jobs.history.unknown"),
        }
    }

    pub fn execution_label(&self) -> Option<JobExecutionLabel> {
        self.stored_step_name
            .as_ref()
            .map(|name| JobExecutionLabel { text: name.clone(), origin: JobExecutionLabelOrigin::Stored })
    }

    /// The Agent keeps its server-local clock as two numbers, `YYYYMMDD` and `HHMMSS`, to the second.
    pub(super) fn local_clock(&self) -> Option<NaiveDateTime> {
        let date = self.run_date.parse::<u32>().ok()?;
        let time = self.run_time.parse::<u32>().ok()?;
        NaiveDate::from_ymd_opt((date / 10000).try_into().ok()?, date / 100 % 100, date % 100)?.and_hms_opt(
            time / 10000,
            time / 100 % 100,
            time % 100,
        )
    }

    pub fn local_start(&self) -> Option<String> {
        self.local_clock().map(|start| start.format("%Y-%m-%dT%H:%M:%S").to_string())
    }
    pub fn duration_seconds(&self) -> Option<String> {
        self.elapsed_seconds().map(|seconds| seconds.to_string())
    }

    /// `None` while the step is running. What the Agent writes then is no duration, also where it looks like one.
    pub(super) fn elapsed_seconds(&self) -> Option<u64> {
        if self.execution_status() == JobExecutionStatus::InProgress {
            return None;
        }
        let raw = self.run_duration.parse::<u64>().ok()?;
        let (hours, minutes, seconds) = (raw / 10000, raw / 100 % 100, raw % 100);
        (minutes <= 59 && seconds <= 59).then(|| hours * 3600 + minutes * 60 + seconds)
    }
}
