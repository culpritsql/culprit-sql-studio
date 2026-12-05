//! Bind the owner's section preparation to the concrete retained report.

use crate::analysis::pipeline::operational_reports::ReportPreparation;

impl culprit_mysql_knowledge::operational_sections::OperationalSections for ReportPreparation<'_> {
    fn session_memory(&mut self) {
        self.project(
            |reports| &mut reports.session_memory,
            |snapshot, _access| super::explained_session_memory(snapshot),
        );
    }

    fn group_replication(&mut self) {
        // A recorded original retains its own owner even when it appears beside another scan.
        self.reports.group_replication = super::group_replication::explain(self.snapshot);
    }

    fn galera(&mut self) {
        // A recorded original retains its own owner even when it appears beside another scan.
        self.reports.galera = super::galera::explain(self.snapshot);
    }
}
