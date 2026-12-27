//! Both registration and native binding must honor termination of the same approval.
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::SourceShutdown;

use crate::capture_fixtures::baseline_profile::baseline_profile_expectation;
use culprit_core::telemetry::*;
use culprit_native_collector::collector::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_protocol::TelemetryStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[test]
fn ordinary_readers_refuse_a_profile_even_while_its_approval_is_active() {
    use crate::TelemetryRequest;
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
        late_by_seconds: 0,
        purpose: receipt.purpose,
        selector: receipt.selector.clone(),
        subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
        budget: receipt.tested_budget.clone(),
        admission: RecipeAdmission::Measured(Box::new(receipt.clone())),
        keeps_seconds: None,
        uses: None,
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
        let mut source = culprit_read::bind_profiled_source(fixture.reader(), Some(guard));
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
            culprit_read::bind_profiled_source(fixture.reader(), Some(guard))
        } else {
            admission.watch_source(fixture.telemetry_source())
        };
        source.describe().await.unwrap();
        let page = source.read_page(TelemetryStream::ActivityObservations, None).await;
        assert_eq!(fixture.pages(), 1);
        let error = page.expect_err("revoked page");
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
    let mut source = admission.watch_source(fixture.telemetry_source());
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap();
    let error = source.finish().await.expect_err("revoked completion");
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
    let mut source = admission.watch_source(fixture.telemetry_source());
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    active.store(true, Ordering::Release);
    assert!(!cloned.approval_is_active());
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(fixture.closed());
}
