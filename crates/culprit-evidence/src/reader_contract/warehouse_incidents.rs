//! Optional source-free incident lookup. Concrete warehouse/auth/storage composition stays outside this interface.
use culprit_model::Result;
use culprit_protocol::{
    PublishedResourceRequest, PublishedResourceSelector, PublishedResources, WarehouseArtifactQuery,
    WarehouseArtifactReport, WarehouseWindowQuery,
};
use culprit_read::cancellation::CollectionCancellation;
use std::{future::Future, pin::Pin};

pub type WarehouseIncidentTask<'a, Report> = Pin<Box<dyn Future<Output = Result<Report>> + Send + 'a>>;
pub type WarehouseArtifactsTask<'a, Plan> =
    Pin<Box<dyn Future<Output = Result<WarehouseArtifactReport<Plan>>> + Send + 'a>>;
pub type WarehouseWindowTask<'a, Report> = Pin<Box<dyn Future<Output = Result<Report>> + Send + 'a>>;
pub type WarehouseResourcesTask<'a, Collection> =
    Pin<Box<dyn Future<Output = Result<PublishedResources<Collection>>> + Send + 'a>>;

/// Composition selects the concrete Protocol incident and window report instantiations and their native leaves.
pub trait WarehouseIncidentReplies {
    type IncidentReport;
    type WindowReport;
    type Plan;
    type Collection;
}

/// The host installs one independently configured archive reader. Implementations own their bounded action
/// deadline and settle their existing read owner after cancellation; this interface grants no native-source rights.
pub trait WarehouseIncidentReader<Replies: WarehouseIncidentReplies>: Send + Sync {
    fn resources<'a>(
        &'a self,
        request: &'a PublishedResourceRequest,
        cancellation: &'a CollectionCancellation,
    ) -> WarehouseResourcesTask<'a, Replies::Collection>;
    fn window<'a>(
        &'a self,
        request: &'a WarehouseWindowQuery,
        cancellation: &'a CollectionCancellation,
    ) -> WarehouseWindowTask<'a, Replies::WindowReport>;
    fn artifacts<'a>(
        &'a self,
        request: &'a WarehouseArtifactQuery,
        cancellation: &'a CollectionCancellation,
    ) -> WarehouseArtifactsTask<'a, Replies::Plan>;
    fn incident<'a>(
        &'a self,
        resource: &'a PublishedResourceSelector,
        around: &'a str,
        cancellation: &'a CollectionCancellation,
    ) -> WarehouseIncidentTask<'a, Replies::IncidentReport>;
}
