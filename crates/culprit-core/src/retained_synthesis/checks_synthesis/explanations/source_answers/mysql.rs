//! The queue and its participants come from one checked activity frame.
use super::{Explanation, IncidentJournal, Result};
use crate::facts::MysqlFact;
use crate::telemetry::{MysqlAnswer, MysqlPrerequisite};
use culprit_protocol::own_explanations::{ExplainsAnswers, Reopened};

impl ExplainsAnswers<IncidentJournal> for MysqlFact {
    fn explain(
        answer: &MysqlAnswer,
        reopened: &Reopened<'_, IncidentJournal, MysqlPrerequisite, MysqlAnswer>,
    ) -> Result<Explanation> {
        let original = reopened.read.projection();
        if !original.is_read_complete() {
            let mut incident = Explanation::default();
            incident.add_limitation(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
            return Ok(incident);
        }
        let activity = crate::retained_synthesis::activity::recorded(original)?;
        let (report, frame) = crate::retained_synthesis::activity::blocking(&activity, reopened.roster)?;
        answer.metadata_lock().retained_explanation(report.metadata_queue, &frame)
    }
}
