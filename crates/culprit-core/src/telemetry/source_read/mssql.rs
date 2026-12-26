pub use culprit_mssql::source_read::MssqlAnswer;

pub type CurrentExecutionPrerequisite =
    culprit_mssql::source_read::prerequisite::CurrentExecutionPrerequisite<crate::telemetry::ActivityObservation>;
pub type MssqlPrerequisite =
    culprit_mssql::source_read::prerequisite::MssqlPrerequisite<crate::telemetry::ActivityObservation>;
