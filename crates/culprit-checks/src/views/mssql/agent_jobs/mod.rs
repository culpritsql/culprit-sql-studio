use crate::views::jobs::executions::reference;
use crate::views::jobs::{invalid, outcome};
use culprit_core::{
    Error, JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics,
    JobExecutionIdentity, JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection,
    JobExecutionStatus, JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, Metric, Result, format, t,
    telemetry::*,
};
use std::collections::BTreeMap;

pub(crate) mod agent;
pub(crate) mod executions;
