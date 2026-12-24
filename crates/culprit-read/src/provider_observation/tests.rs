use culprit_model::{Error, ErrorCode, Result, error::DatabaseFailure, error_detail::CollectionStop};
use culprit_protocol::{
    provider_observation::{ProviderReadDisposition, ProviderReadKind},
    read_metrics::{NativeSummary, NativeWork},
};

/// This probe only observes the operation itself. No native session can be opened.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
enum NoSession {}

#[test]
fn original_refusals_are_only_exposed_as_settled_after_successful_finalization() {
    let denied = || Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
    let call = |finalization| super::ProviderCall::<(), NoSession>::completed(Err(denied()), finalization, None);
    let refused = call(Ok(())).into_settled().unwrap().unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    let stop = CollectionStop::CancellationUnconfirmed;
    let uncertain = call(Err(stop.error())).into_settled().unwrap_err();
    assert_eq!(CollectionStop::from_error(&uncertain), stop);
    assert_eq!(uncertain.diagnostic(), denied().diagnostic(), "the first failure says why");
    let unsaved = call(Err(CollectionStop::StorageFailed.error())).into_settled().unwrap_err();
    assert_eq!(unsaved.diagnostic(), None, "a failed write has its own cause");
    assert!(call(Ok(())).with_publication_check(Err(denied())).into_settled().is_err());
}

impl NativeSummary for NoSession {
    fn is_valid(&self) -> bool {
        match *self {}
    }
}
impl NativeWork for NoSession {
    type Source = ();
    type Summary = Self;
    fn is_valid(&self) -> bool {
        match *self {}
    }
    fn has_unconfirmed_work(&self) -> bool {
        match *self {}
    }
    fn is_settled(&self) -> bool {
        match *self {}
    }
    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        match *self {}
    }
    fn summary(&self, _: Option<&Self::Source>) -> Result<Self> {
        match *self {}
    }
}
type ProviderCall<T> = super::ProviderCall<T, NoSession>;

#[test]
fn withheld_probe_keeps_the_native_settlement_internal_to_its_owner() {
    let hidden = || Error::not_found("fixture route is absent");
    let cleanup = || CollectionStop::CancellationUnconfirmed.error();
    let denied =
        ProviderCall::completed(Ok("withheld server"), Err(cleanup()), None).with_publication_check(Err(hidden()));
    let (result, finalization, receipt) = denied.into_parts();
    assert_eq!(result.unwrap().unwrap_err().message, hidden().message);
    assert!(finalization.is_ok() && receipt.is_none());

    let owner = super::ProviderReadObservation::<NoSession>::begin(
        "0123456789abcdef0123456789abcdef".into(),
        ProviderReadKind::Probe,
    )
    .unwrap();
    let result = Ok("withheld server");
    let receipt =
        owner.operation().unwrap().source_finished(&result, ProviderReadDisposition::Unconfirmed, Err(cleanup()));
    let attempt = owner.finish_call(Ok(
        ProviderCall::completed(result, Err(cleanup()), receipt).with_publication_check(Err(hidden()))
    ));
    assert_eq!(attempt.acquisition.native_disposition, ProviderReadDisposition::Unconfirmed);
    assert_eq!(
        CollectionStop::from_error(attempt.finalization.as_ref().unwrap_err()),
        CollectionStop::CancellationUnconfirmed
    );
    assert!(attempt.acquisition().is_none() && attempt.finalization().is_none());
    assert_eq!(attempt.into_parts().unwrap_err().message, hidden().message);
}
