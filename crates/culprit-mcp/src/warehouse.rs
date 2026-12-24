//! One explicit host grant for read-only access to the injected reader's configured archive namespace.
use culprit_core::warehouse_projection::BuiltinWarehouseReplies;
use culprit_evidence::reader_contract::{WarehouseFleetReader, WarehouseIncidentReader};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    t,
};
use culprit_workspace::presentation::disclosed::ArchiveAccess;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Native saved-connection access is independent. This grant permits observed-resource listing, fleet rollups and
/// incident/artifact reads inside the reader's configured warehouse/recovery namespace. Backend credentials keep
/// their own rights. Revocation is monotonic: a host must deliberately install a new delegation to grant access again.
pub struct WarehouseDelegation {
    reader: Arc<dyn WarehouseIncidentReader<BuiltinWarehouseReplies>>,
    fleet: Option<Arc<dyn WarehouseFleetReader>>,
    active: AtomicBool,
}

impl ArchiveAccess for WarehouseDelegation {
    fn confirm(&self) -> Result<()> {
        self.check()
    }
}

impl WarehouseDelegation {
    pub fn read_only(reader: Arc<dyn WarehouseIncidentReader<BuiltinWarehouseReplies>>) -> Self {
        Self { reader, fleet: None, active: AtomicBool::new(true) }
    }

    pub fn with_fleet(mut self, fleet: Arc<dyn WarehouseFleetReader>) -> Self {
        self.fleet = Some(fleet);
        self
    }

    pub fn revoke(&self) {
        self.active.store(false, Ordering::Release);
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.active.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Error::new(ErrorCode::PermissionDenied, t!("mcp.warehouse.access_denied")))
        }
    }

    pub(crate) fn reader(&self) -> Result<&dyn WarehouseIncidentReader<BuiltinWarehouseReplies>> {
        self.check()?;
        Ok(self.reader.as_ref())
    }

    pub(crate) fn fleet(&self) -> Result<&dyn WarehouseFleetReader> {
        self.check()?;
        self.fleet.as_deref().ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("mcp.fleet_attention.unavailable")))
    }
}
