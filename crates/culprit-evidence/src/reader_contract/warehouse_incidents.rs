//! Optional source-free incident lookup. Concrete warehouse/auth/storage composition stays outside this interface.
use culprit_model::Result;
use culprit_protocol::{
    PublishedResourceRequest, PublishedResourceSelector, PublishedResourceWindow, PublishedResources,
    WarehouseArtifactQuery, WarehouseArtifactReport, WarehouseWindowQuery, WarehouseWindowView, invalid_request_field,
};
use std::{future::Future, pin::Pin};
use tokio_util::sync::CancellationToken;

pub type WarehouseIncidentTask<'a, Report> = Pin<Box<dyn Future<Output = Result<Report>> + Send + 'a>>;
pub type WarehouseArtifactsTask<'a, Plan> =
    Pin<Box<dyn Future<Output = Result<WarehouseArtifactReport<Plan>>> + Send + 'a>>;
pub type WarehouseWindowTask<'a, Report> = Pin<Box<dyn Future<Output = Result<Report>> + Send + 'a>>;
pub type WarehouseResourcesTask<'a, Collection> =
    Pin<Box<dyn Future<Output = Result<PublishedResources<Collection>>> + Send + 'a>>;

pub use culprit_protocol::WarehouseIncidentReplies;

/// Resource discovery supplies the database. A point lookup uses the reader's clock,
/// while a window fixes both native bounds and the independent publication cutoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentTime<'a> {
    Around(&'a str),
    Window { window: &'a PublishedResourceWindow, as_of: &'a str },
}

impl<'a> IncidentTime<'a> {
    /// An incident lookup uses one whole window. No workload page or cursor is read.
    pub fn for_window(query: &'a WarehouseWindowQuery) -> Result<Self> {
        query.validate()?;
        if query.view != WarehouseWindowView::CompatibleWorkload {
            return Err(invalid_request_field("view"));
        }
        crate::analytical::evidence::IncidentCandidateSelection::Around {
            database: query.resource.database.clone(),
            from: query.window.from.clone(),
            until: query.window.until.clone(),
        }
        .validate()
        .map_err(|_| invalid_request_field("window"))?;
        Ok(Self::Window { window: &query.window, as_of: &query.as_of })
    }
}

/// The host installs one independently configured archive reader. Implementations own their bounded action
/// deadline and settle their existing read owner after cancellation; this interface grants no native-source rights.
pub trait WarehouseIncidentReader<Replies: WarehouseIncidentReplies>: Send + Sync {
    fn resources<'a>(
        &'a self,
        request: &'a PublishedResourceRequest,
        cancellation: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a, Replies::Collection>;
    fn window<'a>(
        &'a self,
        request: &'a WarehouseWindowQuery,
        cancellation: &'a CancellationToken,
    ) -> WarehouseWindowTask<'a, Replies::WindowReport>;
    fn artifacts<'a>(
        &'a self,
        request: &'a WarehouseArtifactQuery,
        cancellation: &'a CancellationToken,
    ) -> WarehouseArtifactsTask<'a, Replies::Plan>;
    fn incident<'a>(
        &'a self,
        resource: &'a PublishedResourceSelector,
        time: IncidentTime<'a>,
        cancellation: &'a CancellationToken,
    ) -> WarehouseIncidentTask<'a, Replies::IncidentReport>;
}
