//! Bind the owner's section preparation to the concrete retained report.

use crate::NativeDetail;
use crate::analysis::pipeline::operational_reports::ReportPreparation;

impl culprit_mysql_knowledge::operational_sections::OperationalSections for ReportPreparation<'_> {
    fn session_memory(&mut self) {
        self.project(
            |snapshot, _access| super::explained_session_memory(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::SessionMemory(Box::new(value)).bind(origin)),
        );
    }

    fn group_replication(&mut self) {
        if let Some(reports) = super::group_replication::explain(self.snapshot) {
            self.retained(NativeDetail::GroupReplication(reports));
        }
    }

    fn galera(&mut self) {
        if let Some(reports) = super::galera::explain(self.snapshot) {
            self.retained(NativeDetail::Galera(reports));
        }
    }
}
