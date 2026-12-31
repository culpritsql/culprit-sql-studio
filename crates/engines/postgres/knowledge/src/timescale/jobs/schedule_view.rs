//! Present scheduler observations using the source's retained outcome and metadata.
use super::evidence::{
    TimescaleJobLastRun, TimescaleJobPoint, TimescaleJobProcedureOrigin, TimescaleJobRun, TimescaleJobState,
    TimescaleJobTimestamp, TimescaleReportedJobState,
};
use culprit_model::{
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionStatus, Metric, SectionEntry, i18n::Message, key, message,
    t,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SchedulePriority {
    FailedRun,
    LastRunFailed,
    RetainedRun,
    Configuration,
}

impl TimescaleJobPoint<'_> {
    pub(super) fn presentation_priority(self) -> SchedulePriority {
        match self {
            Self::Run(run) if run.completed_successfully() == Some(false) => SchedulePriority::FailedRun,
            Self::State(state)
                if state
                    .statistics
                    .as_ref()
                    .is_some_and(|s| s.last_run_status == Some(TimescaleJobLastRun::Failed)) =>
            {
                SchedulePriority::LastRunFailed
            }
            Self::Run(_) => SchedulePriority::RetainedRun,
            _ => SchedulePriority::Configuration,
        }
    }
}

impl TimescaleJobState {
    pub(super) fn section_entry(&self, duplicate: bool) -> (SectionEntry, Vec<Metric>) {
        let mut explanation = match self.statistics.as_ref().and_then(|stats| stats.reported_job_state.as_ref()) {
            Some(TimescaleReportedJobState::Running) => message!("view.jobs.state.running"),
            Some(TimescaleReportedJobState::Scheduled) => message!("view.jobs.state.scheduled"),
            Some(TimescaleReportedJobState::Paused) => message!("view.jobs.state.paused"),
            _ => message!("view.jobs.state.unknown"),
        };
        if duplicate {
            explanation = Message::append_paragraph(explanation, message!("view.jobs.limit.duplicates"));
        }
        let mut metrics = vec![
            Metric::said_text(key!("view.jobs.metric.observed_at"), &self.observed_at),
            Metric::said_text(key!("view.jobs.metric.scheduled"), self.scheduled.to_string()),
            Metric::said_text(
                key!("view.jobs.metric.procedure"),
                format!("{}.{}", self.procedure.schema, self.procedure.name),
            ),
            Metric::said_text(key!("view.jobs.metric.owner"), &self.owner),
            Metric::said_text(key!("view.jobs.metric.schedule_interval"), &self.schedule_interval),
            Metric::said_text(key!("view.jobs.metric.max_runtime"), &self.max_runtime),
            Metric::said_text(key!("view.jobs.metric.retry_period"), &self.retry_period),
            Metric::said_text(key!("view.jobs.metric.max_retries"), &self.max_retries),
        ];
        if let Some(check) = &self.configuration_check {
            metrics.push(Metric::said_text(
                key!("view.jobs.metric.configuration_check"),
                format!("{}.{}", check.schema, check.name),
            ));
            explanation = Message::append_paragraph(explanation, message!("view.jobs.configuration_check.recorded"));
        }
        if let Some(fixed) = self.fixed_schedule {
            metrics.push(Metric::said_text(key!("view.jobs.metric.fixed_schedule"), fixed.to_string()));
        }
        for (key, value) in [
            (key!("view.jobs.metric.initial_start"), self.initial_start.as_ref()),
            (key!("view.jobs.metric.next_start"), self.next_start.as_ref()),
        ] {
            if let Some(value) = value {
                metrics.push(Metric::said_text(key, timestamp(value)));
            }
        }
        if let Some(object) = &self.hypertable {
            metrics.push(Metric::said_text(
                key!("view.jobs.metric.associated_object"),
                format!("{}.{}", object.schema, object.name),
            ));
        }
        if let Some(stats) = &self.statistics {
            if let Some(status) = &stats.last_run_status {
                let text = match status {
                    TimescaleJobLastRun::Success => t!("view.jobs.status.success"),
                    TimescaleJobLastRun::Failed => t!("view.jobs.status.failed"),
                    TimescaleJobLastRun::Unknown { native } => native.clone(),
                };
                metrics.push(Metric::said_text(key!("view.jobs.metric.last_status"), text));
            }
            if let Some(TimescaleReportedJobState::Unknown { native }) = &stats.reported_job_state {
                metrics.push(Metric::said_text(key!("view.jobs.metric.native_status"), native));
            }
            for (key, value) in [
                (key!("view.jobs.metric.total_runs"), &stats.total_runs),
                (key!("view.jobs.metric.total_successes"), &stats.total_successes),
                (key!("view.jobs.metric.total_failures"), &stats.total_failures),
                (key!("view.jobs.metric.last_duration"), &stats.last_run_duration),
            ] {
                if let Some(value) = value {
                    metrics.push(Metric::said_text(key, value));
                }
            }
            for (key, value) in [
                (key!("view.jobs.metric.last_start"), stats.last_run_started_at.as_ref()),
                (key!("view.jobs.metric.last_success"), stats.last_successful_finish.as_ref()),
                (key!("view.jobs.metric.stats_next_start"), stats.next_start.as_ref()),
            ] {
                if let Some(value) = value {
                    metrics.push(Metric::said_text(key, timestamp(value)));
                }
            }
        } else {
            explanation = Message::append_paragraph(explanation, message!("view.jobs.state.no_statistics"));
        }
        (schedule_entry(message!("view.jobs.state.title", job = &self.job_id), explanation), metrics)
    }
}

impl TimescaleJobRun {
    pub fn execution_status(&self) -> JobExecutionStatus {
        match self.completed_successfully() {
            Some(false) => JobExecutionStatus::Failed,
            Some(true) => JobExecutionStatus::Succeeded,
            None => JobExecutionStatus::Unknown,
        }
    }

    pub fn execution_label(&self) -> Option<JobExecutionLabel> {
        self.procedure.as_ref().map(|procedure| JobExecutionLabel {
            text: format!("{}.{}", procedure.label.schema, procedure.label.name),
            origin: match procedure.origin {
                TimescaleJobProcedureOrigin::Stored => JobExecutionLabelOrigin::Stored,
                TimescaleJobProcedureOrigin::StoredOrCurrent => JobExecutionLabelOrigin::StoredOrCurrent,
                TimescaleJobProcedureOrigin::Unknown => JobExecutionLabelOrigin::Unknown,
            },
        })
    }

    pub(super) fn section_entry(&self) -> (SectionEntry, Vec<Metric>) {
        let (title, mut explanation) = match self.completed_successfully() {
            Some(false) => {
                let mut explanation = message!("view.jobs.run.failed");
                if let Some(sql_state) = self.failed_with() {
                    let (_, native, _) = crate::family::server_log::words::explanation(
                        sql_state,
                        culprit_postgres_portable::PRIMARY_PRODUCT.label,
                        None,
                    );
                    explanation = Message::append_paragraph(explanation, native.into_message());
                }
                (message!("view.jobs.run.failed_title", job = &self.job_id), explanation)
            }
            Some(true) => {
                (message!("view.jobs.run.success_title", job = &self.job_id), message!("view.jobs.run.success"))
            }
            _ => (message!("view.jobs.run.unverified_title", job = &self.job_id), message!("view.jobs.run.unverified")),
        };
        let mut metrics = vec![
            Metric::said_text(key!("view.jobs.metric.observed_at"), &self.observed_at),
            Metric::said_text(key!("view.jobs.metric.started_at"), &self.started_at),
        ];
        if let Some(succeeded) = self.succeeded {
            metrics.push(Metric::said_text(key!("view.jobs.metric.succeeded"), succeeded.to_string()));
        }
        for (key, value) in [
            (key!("view.jobs.metric.run_id"), &self.native_run_id),
            (key!("view.jobs.metric.finished_at"), &self.finished_at),
            (key!("view.jobs.metric.process_id"), &self.process_id),
            (key!("view.jobs.metric.sql_state"), &self.sql_state),
        ] {
            if let Some(value) = value {
                metrics.push(Metric::said_text(key, value));
            }
        }
        if let Some(procedure) = &self.procedure {
            metrics.push(Metric::said_text(
                key!("view.jobs.metric.reported_procedure"),
                format!("{}.{}", procedure.label.schema, procedure.label.name),
            ));
            explanation = Message::append_paragraph(
                explanation,
                if procedure.origin == TimescaleJobProcedureOrigin::Stored {
                    message!("view.jobs.limit.stored_label")
                } else {
                    message!("view.jobs.limit.labels")
                },
            );
        }
        (schedule_entry(title, explanation), metrics)
    }
}

fn schedule_entry(title: Message, explanation: Message) -> SectionEntry {
    SectionEntry {
        title: title.into(),
        explanation: explanation.into(),
        investigation: vec![message!("view.jobs.investigate").into()],
        verification: vec![message!("view.jobs.verify").into()],
        values: Vec::new(),
    }
}

fn timestamp(point: &TimescaleJobTimestamp) -> String {
    match point {
        TimescaleJobTimestamp::Finite { at } => at.clone(),
        TimescaleJobTimestamp::NegativeInfinity => "-infinity".into(),
        TimescaleJobTimestamp::PositiveInfinity => "infinity".into(),
    }
}
