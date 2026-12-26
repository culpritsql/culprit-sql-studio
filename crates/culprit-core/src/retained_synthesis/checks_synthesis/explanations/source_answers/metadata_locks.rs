//! The queue and its participants come from one checked activity frame.
use super::{ExplainedAnswer, Explanation, Result, VerifiedAnswer};
use crate::telemetry::MysqlAnswer;

impl ExplainedAnswer for MysqlAnswer {
    fn explain(&self, &VerifiedAnswer { result, roster, .. }: &VerifiedAnswer<'_, '_>) -> Result<Explanation> {
        let original = result.projection();
        if !original.is_read_complete() {
            let mut incident = Explanation::default();
            incident.add_limitation(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
            return Ok(incident);
        }
        let activity = crate::retained_synthesis::activity::recorded(original)?;
        let (report, frame) = crate::retained_synthesis::activity::blocking(&activity, roster)?;
        self.metadata_lock().retained_explanation(report.metadata_queue, &frame)
    }
}
