use crate::telemetry::MysqlDataset;
use culprit_protocol::OperationalWindowRead;

impl MysqlDataset {
    pub(super) fn warehouse_operational_read(self) -> Option<OperationalWindowRead> {
        (self == Self::SessionMemory).then_some(culprit_mysql_knowledge::warehouse_replay::SESSION_MEMORY_READ)
    }
}

impl super::replay::incidents::window::operational::WindowCapture<'_> {
    pub(in crate::warehouse_projection) fn append_session_memory(
        &self,
        telemetry: &mut crate::WindowTelemetry,
    ) -> culprit_model::Result<()> {
        use crate::retained_synthesis::collected_resources::session_memory;
        let capture = self.capture;
        if let Ok(analysis) = session_memory(capture) {
            telemetry.memory_grants.push(crate::WindowMemoryGrantPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: capture.is_read_complete(),
                kind: crate::WindowMemoryGrantKind::SessionMemory,
                report: analysis.report,
            });
        }
        Ok(())
    }
}
