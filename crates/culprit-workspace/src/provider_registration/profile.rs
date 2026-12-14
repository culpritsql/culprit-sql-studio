//! Revocation stops new source calls; the original source still owns in-flight work and every close outcome.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{SourceShutdown, TelemetryStream};

pub(super) struct ProfileSource {
    source: Box<TelemetrySource>,
    admission: SourceProfileAdmission,
}
impl ProfileSource {
    pub fn new(source: Box<TelemetrySource>, admission: SourceProfileAdmission) -> Self {
        Self { source, admission }
    }
    fn check_approval(&self) -> Result<()> {
        if self.admission.approval_is_active() { Ok(()) } else { Err(CollectionStop::SourceChanged.error()) }
    }
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for ProfileSource {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.check_approval()?;
        self.source.describe().await
    }
    fn query_count(&self) -> u32 {
        self.source.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.source.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.check_approval()?;
        self.source.read_page(stream, cursor).await
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.check_approval()?;
        self.source.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.source.close().await
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::error_detail::CollectionStop;
    use culprit_protocol::SourceShutdown;

    use super::*;
    use crate::capture_fixtures::baseline_profile::baseline_profile_expectation;
    use crate::collector::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    #[test]
    fn ordinary_readers_refuse_a_profile_even_while_its_approval_is_active() {
        use culprit_core::TelemetryRequest;
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
        let request = fixture.request();
        let context = fixture.source.activity_read_context().unwrap();
        let profile = baseline_profile_expectation(&request, &context, || true);
        let ordinary = TelemetryRequest::Ordinary(&request);
        assert!(std::ptr::eq(ordinary.require_ordinary().unwrap(), &request));
        let profiled = TelemetryRequest::Profiled { request: &request, profile: &profile };
        assert_eq!(profiled.require_ordinary().unwrap_err().code, culprit_model::error::ErrorCode::Unsupported);
    }

    #[test]
    fn a_measured_profile_cannot_authorize_a_changed_recipe_with_the_same_receipt() {
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
        let request = fixture.request();
        let context = fixture.source.activity_read_context().unwrap();
        let profile = baseline_profile_expectation(&request, &context, || true);
        let receipt = profile.qualification().unwrap();
        let mut recipe = RecipeDescriptor {
            id: receipt.recipe_id.clone(),
            version: receipt.recipe_version,
            purpose: receipt.purpose,
            selector: receipt.selector.clone(),
            subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
            budget: receipt.tested_budget.clone(),
            admission: RecipeAdmission::Measured(Box::new(receipt.clone())),
        };
        assert!(recipe.is_valid());
        assert!(profile.matches_recipe(&recipe));
        recipe.version += 1;
        assert!(!recipe.is_valid());
        assert!(!profile.matches_recipe(&recipe));
    }

    #[test]
    fn formatting_an_admission_cannot_poll_or_retire_its_shared_approval() {
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
        let request = fixture.request();
        let context = fixture.source.activity_read_context().unwrap();
        let active = Arc::new(AtomicBool::new(false));
        let polled = Arc::new(AtomicBool::new(false));
        let admission = baseline_profile_expectation(&request, &context, {
            let active = active.clone();
            let polled = polled.clone();
            move || {
                polled.store(true, Ordering::Release);
                active.load(Ordering::Acquire)
            }
        });
        let cloned = admission.clone();
        let diagnostic = format!("{admission:?}");
        assert!(!diagnostic.contains(admission.route_revision()));
        assert!(!polled.load(Ordering::Acquire));

        active.store(true, Ordering::Release);
        assert!(cloned.approval_is_active());
        assert!(polled.load(Ordering::Acquire));
        active.store(false, Ordering::Release);
        assert!(!admission.approval_is_active());
        active.store(true, Ordering::Release);
        assert!(!cloned.approval_is_active());
    }

    #[tokio::test]
    async fn a_revoked_profile_refuses_native_completion_and_keeps_the_original_shutdown() {
        for retired in [false, true] {
            let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Unconfirmed);
            let request = fixture.request();
            let context = fixture.source.activity_read_context().unwrap();
            let active = Arc::new(AtomicBool::new(true));
            let flag = active.clone();
            let admission = baseline_profile_expectation(&request, &context, move || flag.load(Ordering::Acquire));
            let guard = admission.open_guard(&request).unwrap();
            guard.check_connection(Some(1)).unwrap();
            let mut source = culprit_core::read_adapter::bind_profiled_source(fixture.reader(), Some(guard));
            source.describe().await.unwrap();
            source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap();
            active.store(!retired, Ordering::Release);
            let result = source.finish().await;
            assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
            assert!(fixture.closed());
            if retired {
                assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
                assert_eq!(fixture.finishes(), 0);
            } else {
                assert_eq!(result.unwrap(), SourceCompletion::Verified);
                assert_eq!(fixture.finishes(), 1);
            }
        }
    }

    #[tokio::test]
    async fn revoking_the_original_approval_during_a_page_withholds_its_rows_and_settles_the_same_reader() {
        for native in [false, true] {
            let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Unconfirmed);
            let request = fixture.request();
            let context = fixture.source.activity_read_context().unwrap();
            let progress = fixture.clone();
            let admission = baseline_profile_expectation(&request, &context, move || progress.pages() == 0);
            let mut source: Box<TelemetrySource> = if native {
                let guard = admission.open_guard(&request).unwrap();
                guard.check_connection(Some(1)).unwrap();
                culprit_core::read_adapter::bind_profiled_source(fixture.reader(), Some(guard))
            } else {
                Box::new(ProfileSource::new(fixture.telemetry_source(), admission.clone()))
            };
            source.describe().await.unwrap();
            let page = source.read_page(TelemetryStream::ActivityObservations, None).await;
            assert_eq!(fixture.pages(), 1);
            let error = page.err().expect("revoked page");
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            assert!(source.finish().await.is_err());
            assert_eq!(fixture.finishes(), 0);
            assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
            assert!(fixture.closed());
        }
    }

    #[tokio::test]
    async fn retirement_during_completion_withholds_the_verified_witness_without_repeating_the_call() {
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Unconfirmed);
        let request = fixture.request();
        let context = fixture.source.activity_read_context().unwrap();
        let progress = fixture.clone();
        let admission = baseline_profile_expectation(&request, &context, move || progress.finishes() == 0);
        let mut source = ProfileSource::new(fixture.telemetry_source(), admission);
        source.describe().await.unwrap();
        source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap();
        let error = source.finish().await.err().expect("revoked completion");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(source.finish().await.is_err());
        assert_eq!(fixture.finishes(), 1);
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert!(fixture.closed());
    }

    #[tokio::test]
    async fn retirement_observed_by_the_outer_gate_cannot_be_healed_before_the_native_guard_or_close() {
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Unconfirmed);
        let request = fixture.request();
        let context = fixture.source.activity_read_context().unwrap();
        let active = Arc::new(AtomicBool::new(true));
        let flag = active.clone();
        let admission = baseline_profile_expectation(&request, &context, move || flag.load(Ordering::Acquire));
        let cloned = admission.clone();
        let mut source = ProfileSource::new(fixture.telemetry_source(), admission);
        active.store(false, Ordering::Release);
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
        active.store(true, Ordering::Release);
        assert!(!cloned.approval_is_active());
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert!(fixture.closed());
    }
}
