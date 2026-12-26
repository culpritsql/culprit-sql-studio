//! Attach the owner's interpretation to the concrete native read.
use super::MssqlFact;

pub(crate) trait MssqlReportFact {
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
}

impl MssqlReportFact for MssqlFact {
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::AgentJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }
}
