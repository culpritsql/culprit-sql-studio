//! What may end the collector while it runs. Everything else costs one item, one range or one turn, and the rest goes on.
//!
//! A loop of the collector returns `Ended`, and only this file makes one. So `?` on an ordinary error doesn't compile in
//! a loop, and a new error can't end the process before somebody adds it to the list here.
use culprit_model::{
    Error, ErrorDetail, Result,
    error::{FailureClass, StorageCode},
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// Another collector has taken over the archive or the files of this one. Both would read the same databases.
    OwnerLost,
    /// What was read, analyzed or sent can't be recorded any more. Going on would do it again after every restart.
    JournalBroken,
    /// Work may still run on a server, and nothing here can keep the next read away from it.
    WorkUnconfirmed,
}

impl Ending {
    /// None if the error costs only what it happened to.
    pub fn of(error: &Error) -> Option<Self> {
        let class = error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref());
        // Only the local journals have a code of their database here. The failure of another file belongs to one item.
        if let Some(FailureClass::Io { code: Some(StorageCode::Native(_)), .. }) = class {
            return Some(Self::JournalBroken);
        }
        // Every problem has its line, so somebody who adds one has to decide.
        match error.detail.as_ref()? {
            ErrorDetail::Outbox(problem) => match problem {
                OutboxProblem::Locked => Some(Self::OwnerLost),
                OutboxProblem::SourceUnconfirmed => Some(Self::WorkUnconfirmed),
                OutboxProblem::Capacity
                | OutboxProblem::CapturesFull
                | OutboxProblem::BytesFull
                | OutboxProblem::RecoveryRequired
                | OutboxProblem::Integrity
                | OutboxProblem::OtherBinding
                | OutboxProblem::OnlyArchiveIntact
                | OutboxProblem::UnsupportedFormat
                | OutboxProblem::MissingCapture
                | OutboxProblem::NoResult
                | OutboxProblem::NoRoom
                | OutboxProblem::Storage
                | OutboxProblem::InvalidLimits => None,
            },
            ErrorDetail::Delivery(problem) => match problem {
                DeliveryProblem::Fenced => Some(Self::OwnerLost),
                DeliveryProblem::InvalidContract
                | DeliveryProblem::DestinationChanged
                | DeliveryProblem::Conflict
                | DeliveryProblem::Integrity
                | DeliveryProblem::Capacity
                | DeliveryProblem::Storage
                | DeliveryProblem::Transport
                | DeliveryProblem::ArchiveSignIn
                | DeliveryProblem::WarehouseSignIn
                | DeliveryProblem::NotReady
                | DeliveryProblem::UnsupportedSchema
                | DeliveryProblem::OtherColumns => None,
            },
            ErrorDetail::CollectionStopped(stop) => match stop {
                CollectionStop::CancellationUnconfirmed => Some(Self::WorkUnconfirmed),
                CollectionStop::Pending
                | CollectionStop::Cancelled
                | CollectionStop::TimedOut
                | CollectionStop::AfterSlowPart
                | CollectionStop::AdmissionExpired
                | CollectionStop::PageLimit
                | CollectionStop::QueryLimit
                | CollectionStop::ByteLimit
                | CollectionStop::RowLimit
                | CollectionStop::Pressure
                | CollectionStop::PressureUnavailable
                | CollectionStop::SourceChanged
                | CollectionStop::SourceUnavailable
                | CollectionStop::DatabaseUnavailable
                | CollectionStop::NoConnection
                | CollectionStop::SourceNotReady
                | CollectionStop::ClockMovedBack
                | CollectionStop::StorageFailed
                | CollectionStop::InvalidPage
                | CollectionStop::MissingDefinitions
                | CollectionStop::RetentionGap => None,
            },
            ErrorDetail::Statement(_)
            | ErrorDetail::ActualPlanStatisticsUnavailable
            | ErrorDetail::ActualPlanExecutionPopulationUnverified
            | ErrorDetail::ActualPlanIdentityUnverified
            | ErrorDetail::ConnectionSecurity
            | ErrorDetail::SourceAdmissionBusy
            | ErrorDetail::SessionActionChanged
            | ErrorDetail::ConnectionNotFound
            | ErrorDetail::ConnectionStoreUnreadable
            | ErrorDetail::EngineMissing => None,
        }
    }
}

/// The end of a loop, with what caused it.
#[derive(Clone, Debug)]
pub struct Ended {
    /// None if no service was running: it couldn't start, or the run had a fixed amount of work.
    ending: Option<Ending>,
    error: Error,
}

impl Ended {
    /// Ends the loop if the result is on the list. Any other error stays with whoever asked for the result.
    pub fn check<T>(result: &Result<T>) -> Result<(), Self> {
        let Err(error) = result else { return Ok(()) };
        Ending::of(error).map_or(Ok(()), |ending| Err(Self { ending: Some(ending), error: error.clone() }))
    }

    /// The schedule and its journal say together what may be read next. If one of them doesn't take a step, nobody knows
    /// that any more, whatever the error is.
    pub fn unrecorded(error: Error) -> Self {
        Self { ending: Some(Ending::of(&error).unwrap_or(Ending::JournalBroken)), error }
    }

    /// Nobody knows any more which servers may still be busy with a read of ours.
    pub fn unconfirmed(error: Error) -> Self {
        Self { ending: Some(Ending::of(&error).unwrap_or(Ending::WorkUnconfirmed)), error }
    }

    /// Before a loop begins, nothing of it can go on. Whoever started it hears of any error at once.
    pub fn at_start(error: Error) -> Self {
        Self { ending: Ending::of(&error), error }
    }

    /// The same for a run with a fixed amount of work, at any time. A service goes on.
    pub fn unless_service<T>(is_service: bool, result: &Result<T>) -> Result<(), Self> {
        Self::check(result)?;
        match result {
            Err(error) if !is_service => Err(Self::at_start(error.clone())),
            _ => Ok(()),
        }
    }

    pub fn ending(&self) -> Option<Ending> {
        self.ending
    }

    pub fn error(&self) -> &Error {
        &self.error
    }

    #[must_use]
    pub fn without_native_detail(self) -> Self {
        Self { error: self.error.without_native_detail(), ..self }
    }
}

/// For the end of the process. A loop can't use it the other way round.
impl From<Ended> for Error {
    fn from(ended: Ended) -> Self {
        ended.error
    }
}

#[cfg(test)]
mod tests;
