//! What a scan of SQL Server says about its worker queue and its resources.

use super::Mssql;
use crate::engines::NativePressure;

impl NativePressure for Mssql {
    fn refresh_resource_signals(
        &self,
        samples: &[crate::ResourceSample],
        taken_at: &str,
        minutes: Option<u32>,
        pressure: &mut Option<crate::Pressure>,
    ) {
        if samples.is_empty() && pressure.is_none() {
            return;
        }
        let pressure = pressure.get_or_insert_with(crate::Pressure::default);
        culprit_mssql::pressure_checks::utilization::signals::refresh(
            samples,
            taken_at,
            minutes,
            &mut pressure.signals,
        );
    }

    fn worker_queue(
        &self,
        snapshot: &crate::SnapshotDraft,
        access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        let pressure = &snapshot.pressure.as_ref()?.base;
        let applications = crate::analysis::support::app_queries_in(snapshot, access);
        culprit_mssql::worker_queue::assess(&snapshot.server, pressure, &snapshot.taken_at, applications)
    }
}
