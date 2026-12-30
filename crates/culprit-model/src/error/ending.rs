//! Which errors say nothing about what was read, because the store didn't give it or somebody stopped the work.
use super::{Error, ErrorCode, ErrorDetail, FailureClass, IoFailure, StorageCode};
use crate::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};

impl Error {
    /// Whether the work has to end here and be tried again: the store can't be read, or a step was stopped. Any other error
    /// is about the one thing that was read, so it costs only that, also if nobody has seen this error before.
    ///
    /// Nothing here has a branch for everything else. Whoever adds a kind of error has to decide.
    pub fn ends_the_work(&self) -> bool {
        match self.diagnostic().and_then(|diagnostic| diagnostic.class) {
            Some(FailureClass::Http(_) | FailureClass::Database { .. }) => return true,
            Some(FailureClass::Io { code: Some(StorageCode::Native(_)), .. }) => return true,
            Some(FailureClass::Io { kind, .. }) => {
                return match kind {
                    // One file is gone or broken. The others can still be read.
                    IoFailure::NotFound | IoFailure::Corrupt => false,
                    IoFailure::Permission | IoFailure::Full | IoFailure::Other => true,
                };
            }
            None => {}
        }
        match &self.detail {
            Some(ErrorDetail::Delivery(problem)) => is_of_the_archive(*problem),
            Some(ErrorDetail::Outbox(problem)) => is_of_the_queue(*problem),
            Some(ErrorDetail::CollectionStopped(stop)) => is_a_stop(*stop),
            Some(
                ErrorDetail::ConnectionSecurity
                | ErrorDetail::SourceAdmissionBusy
                | ErrorDetail::ConnectionNotFound
                | ErrorDetail::ConnectionStoreUnreadable,
            ) => true,
            Some(
                ErrorDetail::Statement(_)
                | ErrorDetail::ActualPlanStatisticsUnavailable
                | ErrorDetail::ActualPlanExecutionPopulationUnverified
                | ErrorDetail::ActualPlanIdentityUnverified
                | ErrorDetail::SessionActionChanged
                | ErrorDetail::EngineMissing,
            ) => false,
            None => match self.code {
                ErrorCode::ConnectionFailed
                | ErrorCode::AuthFailed
                | ErrorCode::PermissionDenied
                | ErrorCode::Timeout
                | ErrorCode::QueryFailed => true,
                ErrorCode::InvalidInput
                | ErrorCode::NotFound
                | ErrorCode::Unsupported
                | ErrorCode::Internal
                | ErrorCode::ConfirmationRequired => false,
            },
        }
    }
}

fn is_of_the_archive(problem: DeliveryProblem) -> bool {
    match problem {
        DeliveryProblem::DestinationChanged
        | DeliveryProblem::Fenced
        | DeliveryProblem::Storage
        | DeliveryProblem::Transport
        | DeliveryProblem::ArchiveSignIn
        | DeliveryProblem::WarehouseSignIn
        | DeliveryProblem::NotReady
        | DeliveryProblem::OtherColumns => true,
        DeliveryProblem::InvalidContract
        | DeliveryProblem::Integrity
        // Two rows about the same thing, or another capture than the one that was asked for.
        | DeliveryProblem::Conflict
        | DeliveryProblem::Capacity
        | DeliveryProblem::UnsupportedSchema => false,
    }
}

fn is_of_the_queue(problem: OutboxProblem) -> bool {
    match problem {
        OutboxProblem::Locked
        | OutboxProblem::CapturesFull
        | OutboxProblem::BytesFull
        | OutboxProblem::RecoveryRequired
        | OutboxProblem::SourceUnconfirmed
        | OutboxProblem::Storage
        | OutboxProblem::InvalidLimits => true,
        OutboxProblem::Capacity
        | OutboxProblem::Integrity
        | OutboxProblem::OtherBinding
        | OutboxProblem::OnlyArchiveIntact
        | OutboxProblem::UnsupportedFormat
        | OutboxProblem::MissingCapture
        | OutboxProblem::NoResult
        | OutboxProblem::NoRoom => false,
    }
}

fn is_a_stop(stop: CollectionStop) -> bool {
    match stop {
        CollectionStop::Pending
        | CollectionStop::Cancelled
        | CollectionStop::CancellationUnconfirmed
        | CollectionStop::TimedOut
        | CollectionStop::AfterSlowPart
        | CollectionStop::AdmissionExpired
        | CollectionStop::PageLimit
        | CollectionStop::QueryLimit
        | CollectionStop::ByteLimit
        | CollectionStop::RowLimit
        | CollectionStop::Pressure
        | CollectionStop::PressureUnavailable
        | CollectionStop::SourceUnavailable
        | CollectionStop::DatabaseUnavailable
        | CollectionStop::NoConnection
        | CollectionStop::SourceNotReady
        | CollectionStop::ClockMovedBack
        | CollectionStop::StorageFailed => true,
        CollectionStop::SourceChanged
        | CollectionStop::InvalidPage
        | CollectionStop::MissingDefinitions
        | CollectionStop::RetentionGap => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Message;

    #[test]
    fn an_error_of_the_store_or_a_stop_ends_the_work() {
        let locked = Error::new(ErrorCode::Internal, Message::from("locked"));
        let locked = locked.with_class(FailureClass::Io { kind: IoFailure::Permission, code: None });
        for error in [
            OutboxProblem::Locked.error(),
            OutboxProblem::Storage.error(),
            DeliveryProblem::Transport.error(),
            DeliveryProblem::Storage.error(),
            CollectionStop::Cancelled.error(),
            CollectionStop::TimedOut.error(),
            locked,
        ] {
            assert!(error.ends_the_work(), "{error:?}");
        }
    }

    /// The last two are what nobody has planned for.
    #[test]
    fn an_error_about_what_was_read_costs_only_that() {
        for error in [
            DeliveryProblem::Integrity.error(),
            DeliveryProblem::UnsupportedSchema.error(),
            DeliveryProblem::Capacity.error(),
            OutboxProblem::MissingCapture.error(),
            OutboxProblem::NoRoom.error(),
            CollectionStop::InvalidPage.error(),
            Error::invalid("a number that can't be one"),
            Error::internal("nobody knows"),
        ] {
            assert!(!error.ends_the_work(), "{error:?}");
        }
    }
}
