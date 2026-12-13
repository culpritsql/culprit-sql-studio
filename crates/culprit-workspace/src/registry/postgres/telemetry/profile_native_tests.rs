//! Test-only adapter over the exact selected production profile, with no custom policy or native reader.

use super::*;
use crate::collector::capture::SourceFactory;
use culprit_core::TelemetryProvider;
use culprit_model::{error::Result, plan::digest};
use culprit_protocol::CollectionBudget;
use culprit_read::cancellation::CollectionCancellation;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) struct Factory {
    pub(super) provider: crate::registry::postgres::PostgresBinding,
    pub(super) admission: SourceProfileAdmission,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        self.provider.telemetry_source(culprit_core::TelemetryRequest::Profiled { request, profile: &self.admission })
    }
}
pub(super) fn admission(request: &CollectionRequest, active: Arc<AtomicBool>) -> SourceProfileAdmission {
    let selected = crate::registry::postgres::recipes::declarations()
        .into_iter()
        .find(|recipe| recipe.selector.matches(request))
        .unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = selected.admission else {
        panic!("apply the separate normal snapshot policy promotion locally before native acceptance")
    };
    assert!(crate::registry::postgres::verify_builtin_safety(&policy).unwrap());
    let admission = SourceProfileAdmission::for_builtin(
        digest(b"owned-native-snapshot-route"),
        *policy,
        None,
        request.budget.clone(),
        move || active.load(Ordering::Acquire),
    )
    .unwrap();
    assert!(admission.qualification().is_none(), "source work cost remains unmeasured");
    admission
}
pub(super) async fn specification(
    cancellation: &CollectionCancellation,
) -> culprit_protocol::connection::ConnectionSpec {
    culprit_postgres_provider::native_test_support::case::require_active(cancellation).unwrap();
    let specification = culprit_postgres_provider::native_test_support::connection_spec();
    culprit_postgres_provider::native_test_support::specification(
        specification.database.as_deref().unwrap(),
        CollectionBudget::default(),
    )
    .await
}
