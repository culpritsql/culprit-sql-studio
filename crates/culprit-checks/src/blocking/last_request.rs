//! Where in its transaction a session took the lock that others wait for, as far as two times can say it.
//!
//! It's a hint and no proof. The server names the session that is in the way. Which of its statements took the lock would
//! only show in the server's list of locks.
use culprit_model::derived_diagnosis::DerivedTransactionStart;
use culprit_protocol::{
    activity::{ActivityLock, ActivityPoint, ActivitySession, ActivityWait},
    blocking::BlockingClassifier,
};

/// Whether the holder's transaction is older than what it runs, or than what it ran last if it runs nothing. `None` if
/// that isn't known, or if somebody waits for a lock that the session can hold without a transaction. `rows` are all of
/// the read.
pub(crate) fn lock_start<'r, S: ActivitySession + 'r, L: ActivityLock + 'r>(
    rows: impl IntoIterator<Item = &'r ActivityPoint<S, L>>,
    holder: &ActivityPoint<S, L>,
    classifier: &(impl BlockingClassifier + ?Sized),
) -> Option<DerivedTransactionStart> {
    let named =
        |wait: &ActivityWait<L>| wait.owners.iter().any(|owner| owner.session().as_ref() == Some(&holder.key.session));
    let mut waits = rows.into_iter().filter_map(|row| row.wait.as_ref()).filter(|wait| named(wait));
    if waits.any(|wait| is_for_a_session_lock(wait, classifier)) {
        return None;
    }
    transaction_start(holder, classifier.start_times_round_to_ms())
}

fn is_for_a_session_lock<L>(wait: &ActivityWait<L>, classifier: &(impl BlockingClassifier + ?Sized)) -> bool {
    let identified = wait.identified_resources.iter().map(|resource| resource.native.id.as_str());
    let locks = wait.resources.iter().flatten().filter_map(|lock| lock.resource.as_deref());
    let mut resources = std::iter::once(None).chain(identified.chain(locks).map(Some));
    resources.any(|resource| classifier.lock_can_belong_to_session(wait.native_type.as_deref(), resource))
}

/// Whether what the session runs, or ran last, took the lock that this wait is for: nothing else ran in its transaction,
/// and that isn't a lock that a session can have without a transaction.
pub(super) fn took_the_lock<S: ActivitySession, L: ActivityLock>(
    wait: &ActivityWait<L>,
    holder: &ActivityPoint<S, L>,
    classifier: &(impl BlockingClassifier + ?Sized),
) -> bool {
    holder.session_context.transaction_began_with_request() && !is_for_a_session_lock(wait, classifier)
}

/// Whether a transaction is older than what its session runs, or ran last. Both ages are from one row, so they were
/// measured at the same moment. Times that differ by no more than what the server rounds say nothing.
pub(super) fn transaction_start<S, L>(
    row: &ActivityPoint<S, L>,
    start_times_round_to_ms: u64,
) -> Option<DerivedTransactionStart> {
    let request = if row.idle { row.last_request_age_ms } else { row.key.request.as_ref().and(row.elapsed_ms) };
    let (transaction, request) = (row.transaction_age_ms?.get(), request?.get());
    if transaction.abs_diff(request) <= start_times_round_to_ms {
        None
    } else if transaction > request {
        Some(DerivedTransactionStart::BeforeRequest)
    } else {
        Some(DerivedTransactionStart::DuringRequest)
    }
}

#[cfg(test)]
mod tests {
    use super::{lock_start, transaction_start};
    use crate::blocking::made_up_engine::{ENGINE, Point, idle_session, request, session_owner, waits_on};
    use culprit_model::{
        Counter, NativeIdentity,
        derived_diagnosis::DerivedTransactionStart::{BeforeRequest, DuringRequest},
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_protocol::activity::LockWait;
    use std::convert::Infallible;

    fn aged(mut row: Point, transaction: Option<u64>, last: Option<u64>) -> Point {
        (row.transaction_age_ms, row.last_request_age_ms) = (transaction.map(Counter::new), last.map(Counter::new));
        row
    }

    #[test]
    fn a_transaction_is_older_or_younger_only_beyond_what_the_server_rounds_away() {
        for (transaction, last, start) in [
            (Some(5_011), Some(5_000), Some(BeforeRequest)),
            (Some(5_010), Some(5_000), None),
            (Some(5_000), Some(5_000), None),
            (Some(4_990), Some(5_000), None),
            (Some(4_989), Some(5_000), Some(DuringRequest)),
            (None, Some(5_000), None),
            (Some(5_000), None, None),
        ] {
            let holder = aged(idle_session("43"), transaction, last);
            assert_eq!(transaction_start(&holder, 10), start, "{transaction:?} {last:?}");
        }
        // This request has been running for 4 seconds. When the one before it began doesn't matter.
        for (transaction, start) in [(9_000, BeforeRequest), (3_000, DuringRequest)] {
            let mut running = aged(request("43"), Some(transaction), Some(6_000));
            assert_eq!(transaction_start(&running, 10), Some(start));
            running.key.request = None;
            assert_eq!(transaction_start(&running, 10), None, "nothing says what it runs");
        }
    }

    #[test]
    fn a_lock_that_the_session_can_hold_by_itself_says_nothing_about_the_transaction() {
        let holder = aged(idle_session("43"), Some(4_000), Some(5_000));
        let other = idle_session("44");
        let start = |change: &dyn Fn(&mut Point), owner: &Point| {
            let (mut first, mut second) = (request("41"), request("42"));
            waits_on(&mut first, vec![session_owner(&holder)]);
            waits_on(&mut second, vec![session_owner(owner)]);
            change(&mut second);
            lock_start(&[holder.clone(), other.clone(), first, second], &holder, &ENGINE)
        };
        let named = |row: &mut Point| row.wait.as_mut().unwrap().native_type = Some("NAMED_LOCK".into());
        let identified = |row: &mut Point| {
            let native = NativeIdentity::new("NAME: billing");
            let resource = ObservedWaitResource { kind: WaitResourceKind::DataLock, native };
            row.wait.as_mut().unwrap().identified_resources = vec![resource];
        };
        let listed = |resource: &'static str| {
            move |row: &mut Point| {
                let lock: LockWait<Infallible> =
                    LockWait { session: "42".into(), resource: Some(resource.into()), ..LockWait::default() };
                row.wait.as_mut().unwrap().resources = Some(vec![lock]);
            }
        };
        assert_eq!(start(&|_| (), &holder), Some(DuringRequest), "nobody knows what kind of lock it is");
        assert_eq!(start(&listed("ROW"), &holder), Some(DuringRequest));
        assert_eq!(start(&named, &holder), None);
        assert_eq!(start(&identified, &holder), None);
        assert_eq!(start(&listed("NAME"), &holder), None);
        assert_eq!(start(&named, &other), Some(DuringRequest), "somebody else holds that lock");
    }
}
