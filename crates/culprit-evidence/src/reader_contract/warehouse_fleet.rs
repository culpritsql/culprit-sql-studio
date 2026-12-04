//! Segregated read-only fleet triage interface. Single-resource incident/window readers stay independent (ISP).
use culprit_model::{Error, Result};
use culprit_protocol::{WarehouseFleetReport, WarehouseFleetRequest};
use culprit_read::cancellation::CollectionCancellation;
use std::{future::Future, pin::Pin};

pub type WarehouseFleetTask<'a> = Pin<Box<dyn Future<Output = Result<WarehouseFleetReport>> + Send + 'a>>;

/// Distinguishes a client selection fault from a failure of the configured archive reader.
#[derive(Debug)]
pub enum FleetReadFailure {
    Request(Error),
    Reader(Error),
}

impl From<Error> for FleetReadFailure {
    fn from(error: Error) -> Self {
        Self::Reader(error)
    }
}

impl FleetReadFailure {
    pub fn into_error(self) -> Error {
        match self {
            Self::Request(error) | Self::Reader(error) => error,
        }
    }
}

pub type FleetRequestTask<'a> =
    Pin<Box<dyn Future<Output = std::result::Result<WarehouseFleetReport, FleetReadFailure>> + Send + 'a>>;

pub trait WarehouseFleetReader: Send + Sync {
    fn fleet<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CollectionCancellation,
    ) -> WarehouseFleetTask<'a>;

    /// A reader may find a request fault after authenticating the recovery namespace. By default all reader
    /// failures remain reader failures, even when their error codes resemble argument errors.
    fn fleet_for_request<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CollectionCancellation,
    ) -> FleetRequestTask<'a> {
        Box::pin(async move { self.fleet(request, cancellation).await.map_err(FleetReadFailure::Reader) })
    }
}
