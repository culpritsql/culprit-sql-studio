//! Only the native actor and its acknowledged work may restore fixture cleanup authority.
use super::*;
use crate::activity::memory::native_tests::fixture::Fixture;
use culprit_model::Result;
#[cfg(test)]
use culprit_protocol::CollectionStop;
use std::time::Duration;

/// Native retirement is attempted before the original evidence result is propagated. A positive receipt
/// may reopen cleanup on an evidence failure; native uncertainty never does, and the original failure wins.
pub(super) fn settled_scalar_outcome<T>(
    fixture: &mut Fixture,
    outcome: std::thread::Result<Result<T>>,
    retired: Result<probe::SettledScalarActor>,
) -> Result<(T, probe::SettledScalarActor)> {
    match outcome {
        Ok(Ok(value)) => Ok((value, retired?)),
        original => {
            if let Ok(retired) = retired {
                // A refusal keeps the owner's conservative flag. It cannot replace the first evidence error.
                let _ = fixture.settle_scalar_actor(retired);
            }
            match original {
                Ok(Err(error)) => Err(error),
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    }
}

pub(super) fn after_holder_cleanup<T>(
    captured: std::thread::Result<Result<T>>,
    drained: std::thread::Result<Result<()>>,
) -> std::thread::Result<Result<T>> {
    match captured {
        Err(original) => Err(original),
        Ok(Err(original)) => Ok(Err(original)),
        Ok(Ok(captured)) => match drained {
            Err(original) => Err(original),
            Ok(Err(error)) => Ok(Err(error)),
            Ok(Ok(())) => Ok(Ok(captured)),
        },
    }
}

#[test]
fn original_capture_failure_remains_primary_after_secondary_holder_cleanup_failure() {
    use culprit_model::{Error, ErrorCode};
    let native = Error::new(ErrorCode::QueryFailed, "original native capture failed");
    let cleanup = Error::new(ErrorCode::PermissionDenied, "secondary cleanup failed");
    let observed = after_holder_cleanup::<()>(Ok(Err(native)), Ok(Err(cleanup))).unwrap().unwrap_err();
    assert_eq!(observed.code, ErrorCode::QueryFailed);
    let observed =
        after_holder_cleanup::<()>(Err(Box::new("original panic")), Err(Box::new("cleanup panic"))).unwrap_err();
    assert_eq!(observed.downcast_ref::<&str>(), Some(&"original panic"));
    let observed =
        after_holder_cleanup::<()>(Ok(Err(CollectionStop::SourceUnavailable.error())), Err(Box::new("cleanup panic")))
            .unwrap()
            .unwrap_err();
    assert_eq!(CollectionStop::from_error(&observed), CollectionStop::SourceUnavailable);
    let observed = after_holder_cleanup(Ok(Ok(17)), Ok(Err(CollectionStop::CancellationUnconfirmed.error())))
        .unwrap()
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&observed), CollectionStop::CancellationUnconfirmed);
    assert_eq!(after_holder_cleanup(Ok(Ok(17)), Ok(Ok(()))).unwrap().unwrap(), 17);
}

pub(super) fn native_wait_fits_controller_window(native_wait_ms: f64, sampled_wait_ms: u64, window: Duration) -> bool {
    // This owner includes metadata, transport and response draining. Its duration is only an elapsed upper
    // bound, never native execution/CPU time, peak cost, or exclusive attribution to a grant holder.
    sampled_wait_ms > 0
        && native_wait_ms.is_finite()
        && native_wait_ms >= sampled_wait_ms as f64
        && native_wait_ms <= window.as_secs_f64() * 1000.0
}

#[test]
fn native_grant_wait_milliseconds_fit_only_the_same_request_observed_window() {
    let window = Duration::from_millis(4072);
    assert!(native_wait_fits_controller_window(320.0, 43, window));
    assert!(!native_wait_fits_controller_window(320_000.0, 43, window), "seconds conversion inflates native wait");
    assert!(!native_wait_fits_controller_window(0.320, 43, window), "microseconds cannot cover the observed wait");
    assert!(!native_wait_fits_controller_window(320.0, 321, window), "the sampled wait is a lower bound");
    assert!(!native_wait_fits_controller_window(320.0, 0, window), "an unknown/zero sample proves no positive wait");
    assert!(!native_wait_fits_controller_window(320.0, 43, Duration::from_millis(319)));
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert!(!native_wait_fits_controller_window(invalid, 43, window));
    }
}

pub(super) async fn start_scalar_probe(
    fixture: &mut Fixture,
    bind_receipt: fn(crate::SourceReadMetrics) -> serde_json::Value,
) -> Result<Box<Probe>> {
    let cancellation = fixture.cancellation.clone();
    crate::test_support::owned_case::require_active(&cancellation)?;
    fixture.begin_scalar_actor()?;
    let application = fixture.scalar_application()?;
    let (admitted, database) = fixture.original_context()?;
    let probe = Box::new(
        Probe::granted_counted(
            admitted,
            database,
            IndexCoverage::LookupRequired,
            &application,
            &cancellation,
            bind_receipt,
        )
        .await,
    );
    fixture.register_scalar_actor(probe.actor().identity())?;
    Ok(probe)
}
