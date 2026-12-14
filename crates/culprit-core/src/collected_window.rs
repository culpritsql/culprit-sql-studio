//! Bind the portable window contract to the installed workload and findings.
use crate::{Finding, JobExecutionIdentity, Workload};
use culprit_protocol::collected_window;

pub type CollectedWindowSection = collected_window::CollectedWindowSection<Workload, Finding, JobExecutionIdentity>;
pub type CollectedQueryWindowAnalysis =
    collected_window::CollectedQueryWindowAnalysis<Workload, Finding, JobExecutionIdentity>;
pub type CollectedWindowComparison = collected_window::CollectedWindowComparison<JobExecutionIdentity>;
