//! Optional source-free incident lookup. Concrete warehouse/auth/storage composition stays outside this interface.
use culprit_model::Result;
use culprit_protocol::{
    PublishedResourceRequest, PublishedResourceSelector, PublishedResourceWindow, PublishedResources,
    WarehouseArtifactQuery, WarehouseArtifactReport, WarehouseWindowQuery, invalid_request_field,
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
    pub fn for_window(
        resource: &PublishedResourceSelector,
        window: &'a PublishedResourceWindow,
        as_of: &'a str,
    ) -> Result<Self> {
        culprit_model::parse_zero_offset(as_of).map_err(|_| invalid_request_field("as_of"))?;
        crate::analytical::evidence::IncidentCandidateSelection::Around {
            database: resource.database.clone(),
            from: window.from.clone(),
            until: window.until.clone(),
        }
        .validate()
        .map_err(|_| invalid_request_field("window"))?;
        Ok(Self::Window { window, as_of })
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::IncidentDatabaseSelector;

    #[test]
    fn exact_incident_window_keeps_its_cutoff_and_obeys_the_discovery_limit() {
        let key = culprit_model::plan::digest(b"orders");
        let resource = PublishedResourceSelector {
            database: IncidentDatabaseSelector::from_key(&key).unwrap(),
            namespace_id: key,
        };
        let mut window =
            PublishedResourceWindow { from: "2026-12-01T10:00:00Z".into(), until: "2026-12-02T10:00:00Z".into() };
        let as_of = "2026-12-02T09:59:49.1234567Z";
        assert_eq!(
            IncidentTime::for_window(&resource, &window, as_of).unwrap(),
            IncidentTime::Window { window: &window, as_of }
        );
        assert!(IncidentTime::for_window(&resource, &window, "2026-12-02T09:00:00+02:00").is_err());
        window.until = "2026-12-02T10:00:00.001Z".into();
        assert!(IncidentTime::for_window(&resource, &window, as_of).is_err());
        window.until.clone_from(&window.from);
        assert!(IncidentTime::for_window(&resource, &window, as_of).is_err());
    }
}
