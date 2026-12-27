use super::*;
use culprit_model::{error::ErrorCode, locate_error};
use rusqlite::ffi;

/// As the journal of the fleet reports it: without a problem that anybody could match.
fn untyped() -> Error {
    locate_error!(Error::new(ErrorCode::Internal, "the schedule can't be used"))
}

fn sqlite(code: i32, error: Error) -> Error {
    let cause = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
    crate::failure::journal_failure(error, &cause)
}

#[test]
fn a_lost_owner_a_broken_journal_and_unconfirmed_work_end_the_collector() {
    for (error, ending) in [
        (DeliveryProblem::Fenced.error(), Ending::OwnerLost),
        (OutboxProblem::Locked.error(), Ending::OwnerLost),
        (OutboxProblem::SourceUnconfirmed.error(), Ending::WorkUnconfirmed),
        (CollectionStop::CancellationUnconfirmed.error(), Ending::WorkUnconfirmed),
        (sqlite(ffi::SQLITE_FULL, OutboxProblem::Storage.error()), Ending::JournalBroken),
        (sqlite(ffi::SQLITE_IOERR_WRITE, DeliveryProblem::Storage.error()), Ending::JournalBroken),
        (sqlite(ffi::SQLITE_CORRUPT, untyped()), Ending::JournalBroken),
    ] {
        assert_eq!(Ending::of(&error), Some(ending), "{error:?}");
        let ended = Ended::check(&Err::<(), _>(error.clone())).unwrap_err();
        assert_eq!((ended.ending(), ended.error().detail), (Some(ending), error.detail));
        assert_eq!(Error::from(ended.without_native_detail()).message, error.message);
    }
}

#[test]
fn every_other_error_costs_only_what_it_happened_to() {
    let file = crate::failure::io_failure(OutboxProblem::Storage.error(), &std::io::Error::from_raw_os_error(28));
    let row = sqlite(ffi::SQLITE_CONSTRAINT_UNIQUE, OutboxProblem::Storage.error());
    let outbox = [
        OutboxProblem::Capacity,
        OutboxProblem::CapturesFull,
        OutboxProblem::BytesFull,
        OutboxProblem::RecoveryRequired,
        OutboxProblem::Integrity,
        OutboxProblem::OtherBinding,
        OutboxProblem::OnlyArchiveIntact,
        OutboxProblem::UnsupportedFormat,
        OutboxProblem::MissingCapture,
        OutboxProblem::NoResult,
        OutboxProblem::NoRoom,
        OutboxProblem::Storage,
        OutboxProblem::InvalidLimits,
    ];
    let delivery = [
        DeliveryProblem::InvalidContract,
        DeliveryProblem::DestinationChanged,
        DeliveryProblem::Conflict,
        DeliveryProblem::Integrity,
        DeliveryProblem::Capacity,
        DeliveryProblem::Storage,
        DeliveryProblem::Transport,
        DeliveryProblem::ArchiveSignIn,
        DeliveryProblem::WarehouseSignIn,
        DeliveryProblem::NotReady,
        DeliveryProblem::UnsupportedSchema,
        DeliveryProblem::OtherColumns,
    ];
    let stops = [CollectionStop::InvalidPage, CollectionStop::ByteLimit, CollectionStop::SourceChanged];
    let errors = outbox.map(OutboxProblem::error).into_iter().chain(delivery.map(DeliveryProblem::error));
    for error in errors.chain(stops.map(CollectionStop::error)).chain([untyped(), file, row]) {
        assert_eq!(Ending::of(&error), None, "{error:?}");
        assert!(Ended::check(&Err::<(), _>(error)).is_ok());
    }
    assert!(Ended::check(&Ok(7)).is_ok());
}

#[test]
fn what_cannot_be_recorded_ends_the_collector_whatever_the_error_is() {
    assert_eq!(Ended::unrecorded(untyped()).ending(), Some(Ending::JournalBroken));
    assert_eq!(Ended::unrecorded(DeliveryProblem::Fenced.error()).ending(), Some(Ending::OwnerLost));
    assert_eq!(Ended::unconfirmed(untyped()).ending(), Some(Ending::WorkUnconfirmed));
    let broken = sqlite(ffi::SQLITE_CORRUPT, untyped());
    assert_eq!(Ended::unconfirmed(broken).ending(), Some(Ending::JournalBroken));
}

#[test]
fn only_a_start_and_a_run_with_a_fixed_amount_of_work_end_with_any_error() {
    let failed = Err::<(), _>(untyped());
    assert!(Ended::unless_service(true, &failed).is_ok());
    assert!(Ended::unless_service(false, &Ok(())).is_ok());
    let ended = Ended::unless_service(false, &failed).unwrap_err();
    assert_eq!((ended.ending(), ended.error().message.clone()), (None, untyped().message));
    assert_eq!(Ended::at_start(untyped()).ending(), None);
    for is_service in [true, false] {
        let lost = Err::<(), _>(OutboxProblem::Locked.error());
        assert_eq!(Ended::unless_service(is_service, &lost).unwrap_err().ending(), Some(Ending::OwnerLost));
    }
}

/// Whether `?` turns an ordinary error into a `T`. The first method exists only then, and a call prefers it.
struct FromAnyError<T>(std::marker::PhantomData<T>);
impl<T: From<Error>> FromAnyError<T> {
    fn compiles(&self) -> bool {
        true
    }
}
trait Otherwise {
    fn compiles(&self) -> bool;
}
impl<T> Otherwise for &FromAnyError<T> {
    fn compiles(&self) -> bool {
        false
    }
}

/// With such a conversion, any new error in a loop could end the collector, and nobody would have decided it.
#[test]
fn no_error_ends_a_loop_by_itself() {
    // Both are references, because only those have the two methods to choose from.
    let (ended, error) =
        (&FromAnyError::<Ended>(std::marker::PhantomData), &FromAnyError::<Error>(std::marker::PhantomData));
    assert!(!ended.compiles());
    assert!(error.compiles(), "the test would see a conversion");
}
