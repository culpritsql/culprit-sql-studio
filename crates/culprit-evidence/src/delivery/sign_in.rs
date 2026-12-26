//! A sign-in that failed: nobody got a credential for the archive or the warehouse, or the store refused it.
use culprit_model::error::{DatabaseFailure, FailureClass, HttpFailure};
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
    /// The store answered a request that carried the credential with this failure. Every store asks here, so that a
    /// refused credential means the same as one that nobody got.
    pub fn refused(self, class: FailureClass) -> Error {
        let is_about_the_credential = matches!(
            class,
            FailureClass::Http(HttpFailure::Authentication)
                | FailureClass::Database { kind: DatabaseFailure::Permission, .. }
        );
        let problem = if is_about_the_credential { self.problem() } else { DeliveryProblem::Transport };
        problem.error().with_class(class)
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
    use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass, HttpFailure};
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

    #[test]
    fn a_refused_credential_is_a_failed_sign_in_and_every_other_answer_is_an_outage() {
        let database = |kind| FailureClass::Database { kind, code: Some(DatabaseCode::Number(497)) };
        for (class, is_sign_in) in [
            (FailureClass::Http(HttpFailure::Authentication), true),
            (database(DatabaseFailure::Permission), true),
            (database(DatabaseFailure::MissingObject), false),
            (FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: None }), false),
            (FailureClass::Http(HttpFailure::Server), false),
            (FailureClass::Http(HttpFailure::Other), false),
        ] {
            for store in [SignIn::Archive, SignIn::Warehouse] {
                let error = store.refused(class);
                assert_eq!(SignIn::of(&error), is_sign_in.then_some(store), "{class:?}");
                assert_eq!(error.diagnostic().unwrap().class, Some(class));
                assert!(is_sign_in || error.detail == DeliveryProblem::Transport.error().detail, "{class:?}");
            }
        }
    }
}
