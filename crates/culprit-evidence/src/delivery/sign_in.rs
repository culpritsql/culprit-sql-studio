//! A sign-in that failed, before anything was asked of the archive or the warehouse.
use culprit_model::{Error, ErrorDetail, error_detail::DeliveryProblem, locate_error};

/// What the credential was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignIn {
    Archive,
    Warehouse,
}
impl SignIn {
    fn problem(self) -> DeliveryProblem {
        match self {
            Self::Archive => DeliveryProblem::ArchiveSignIn,
            Self::Warehouse => DeliveryProblem::WarehouseSignIn,
        }
    }
    /// Whoever needs the store tries again later, as when it doesn't answer. The error still says what went wrong.
    pub fn failed(self, cause: Error) -> Error {
        let error = cause.with_detail(ErrorDetail::Delivery(self.problem()));
        match self {
            Self::Archive => locate_error!(error, "delivery.archive.sign_in"),
            Self::Warehouse => locate_error!(error, "delivery.warehouse.sign_in"),
        }
    }
    /// Which sign-in this error is about, if any.
    pub fn of(error: &Error) -> Option<Self> {
        match error.detail? {
            ErrorDetail::Delivery(DeliveryProblem::ArchiveSignIn) => Some(Self::Archive),
            ErrorDetail::Delivery(DeliveryProblem::WarehouseSignIn) => Some(Self::Warehouse),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SignIn;
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_model::{Error, ErrorCode, error_detail::DeliveryProblem};

    #[test]
    fn a_failed_sign_in_says_for_which_store_and_keeps_its_cause() {
        let throttled = FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(7) });
        let cause = Error::new(ErrorCode::AuthFailed, "no token").with_class(throttled);
        for store in [SignIn::Archive, SignIn::Warehouse] {
            let error = store.failed(cause.clone());
            assert_eq!((error.code, error.message.as_str()), (ErrorCode::AuthFailed, "no token"));
            assert_eq!(error.diagnostic().unwrap().class, Some(throttled));
            assert_eq!(SignIn::of(&error), Some(store));
        }
        assert_eq!(SignIn::of(&cause), None);
        assert_eq!(SignIn::of(&DeliveryProblem::Transport.error()), None);
    }
}
