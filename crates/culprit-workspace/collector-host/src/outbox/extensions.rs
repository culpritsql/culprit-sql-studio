//! Dependency-inversion hooks so higher-layer domain stores participate in capture store transactions without cycles.
use super::{CaptureStore, artifacts::ValidatedCapture, qualification_types::QualificationLeases, repository::Capture};
use culprit_core::telemetry::{CollectionRequest, OutboxLimits};
use culprit_model::Result;
use rusqlite::{Connection, Transaction};

pub(crate) type MetadataBytesFn = fn(&Connection) -> Result<u64>;

pub(crate) fn zero_metadata_bytes(_conn: &Connection) -> Result<u64> {
    Ok(0)
}

pub(crate) trait OutboxExtensions: Send {
    fn schemas(&self) -> &'static [&'static str];
    fn metadata_bytes_fn(&self) -> MetadataBytesFn;
    fn check_host_ready(&self, conn: &Connection, request: &CollectionRequest) -> Result<()>;
    fn reserve_allowance(
        &self,
        tx: &Transaction<'_>,
        request: &CollectionRequest,
        count: u32,
        used: u64,
        charge: u64,
        limits: &OutboxLimits,
    ) -> Result<()>;
    fn verify_reservation_prerequisites(&mut self, store: &mut CaptureStore, request: &CollectionRequest)
    -> Result<()>;
    fn verify_before_commit(&mut self, store: &mut CaptureStore, validated: &ValidatedCapture) -> Result<()>;
    fn on_capture_committed(
        &self,
        tx: &Transaction<'_>,
        capture: &Capture,
        validated: &ValidatedCapture,
        total_metadata_bytes: MetadataBytesFn,
    ) -> Result<()>;
    fn on_capture_archived(&self, tx: &Transaction<'_>, capture: &Capture) -> Result<()>;
    fn on_capture_evicting(&self, tx: &Transaction<'_>, observation_id: &str) -> Result<()>;
    fn on_before_remove(&self, tx: &Transaction<'_>, observation_id: &str) -> Result<()>;
    fn on_after_remove(&self, tx: &Transaction<'_>) -> Result<()>;
    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases>;
    fn synthesis_registered(&self) -> bool;
    fn set_synthesis_registered(&mut self, registered: bool);
}

#[cfg(test)]
pub(super) struct NoopExtensions;

#[cfg(test)]
impl OutboxExtensions for NoopExtensions {
    fn schemas(&self) -> &'static [&'static str] {
        &[]
    }
    fn metadata_bytes_fn(&self) -> MetadataBytesFn {
        zero_metadata_bytes
    }
    fn check_host_ready(&self, _conn: &Connection, _request: &CollectionRequest) -> Result<()> {
        Ok(())
    }
    fn reserve_allowance(
        &self,
        _tx: &Transaction<'_>,
        _request: &CollectionRequest,
        _count: u32,
        _used: u64,
        _charge: u64,
        _limits: &OutboxLimits,
    ) -> Result<()> {
        Ok(())
    }
    fn verify_reservation_prerequisites(
        &mut self,
        _store: &mut CaptureStore,
        _request: &CollectionRequest,
    ) -> Result<()> {
        Ok(())
    }
    fn verify_before_commit(&mut self, _store: &mut CaptureStore, _validated: &ValidatedCapture) -> Result<()> {
        Ok(())
    }
    fn on_capture_committed(
        &self,
        _tx: &Transaction<'_>,
        _capture: &Capture,
        _validated: &ValidatedCapture,
        _total_metadata_bytes: MetadataBytesFn,
    ) -> Result<()> {
        Ok(())
    }
    fn on_capture_archived(&self, _tx: &Transaction<'_>, _capture: &Capture) -> Result<()> {
        Ok(())
    }
    fn on_capture_evicting(&self, _tx: &Transaction<'_>, _observation_id: &str) -> Result<()> {
        Ok(())
    }
    fn on_before_remove(&self, _tx: &Transaction<'_>, _observation_id: &str) -> Result<()> {
        Ok(())
    }
    fn on_after_remove(&self, _tx: &Transaction<'_>) -> Result<()> {
        Ok(())
    }
    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases> {
        None
    }
    fn synthesis_registered(&self) -> bool {
        false
    }
    fn set_synthesis_registered(&mut self, _registered: bool) {}
}
