//! Unconfirmed native work permanently closes admission for this owner. Only a new owner starts healthy.
use crate::Connecting;
use culprit_model::{Error, ErrorCode, ErrorDetail, Result, error_detail::CollectionStop};
use culprit_protocol::SourceShutdown;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[derive(Clone, Default)]
pub struct ReadFence(Arc<AtomicBool>);

/// An owned worker must explicitly establish shutdown. Panic, abortion and abandoned setup all retain uncertainty.
/// Opening a session takes one, so no statement can run that this provider doesn't know about.
#[must_use = "dropping it closes the provider until a new one is created"]
pub struct ReadWork {
    fence: ReadFence,
    confirmed: bool,
    connecting: Option<Connecting>,
}
impl ReadWork {
    pub fn complete(mut self, shutdown: SourceShutdown) {
        self.confirmed = shutdown == SourceShutdown::Quiescent;
    }
}
impl Drop for ReadWork {
    fn drop(&mut self) {
        if !self.confirmed && self.connecting.as_ref().is_none_or(|connecting| connecting.leave().may_run()) {
            self.fence.mark_uncertain();
        }
    }
}
/// Whether this error leaves open if the statement still runs. A caller that stopped waiting has no proof that it
/// ended. A timeout with the server's own code is an answer, for example after waiting too long for a lock, and a typed
/// read timeout keeps its proof. The provider's own state is checked separately.
pub fn shutdown_unknown(error: &Error) -> bool {
    let answered = || error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some());
    CollectionStop::from_error(error) == CollectionStop::CancellationUnconfirmed
        || (error.code == ErrorCode::Timeout
            && !matches!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)))
            && !answered())
}

impl ReadFence {
    pub fn ensure_available(&self) -> Result<()> {
        if self.is_uncertain() { Err(CollectionStop::CancellationUnconfirmed.error()) } else { Ok(()) }
    }
    pub fn is_uncertain(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    /// What the provider can say about all the work it ever started.
    pub fn shutdown(&self) -> SourceShutdown {
        if self.is_uncertain() { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
    pub fn mark_uncertain(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn start_work(&self) -> Result<ReadWork> {
        self.ensure_available()?;
        Ok(ReadWork { fence: self.clone(), confirmed: false, connecting: None })
    }
    /// For work that first opens a connection. Whoever drops it before a statement was sent leaves nothing behind.
    pub fn start_connecting(&self, connecting: &Connecting) -> Result<ReadWork> {
        let mut work = self.start_work()?;
        work.connecting = Some(connecting.clone());
        Ok(work)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unconfirmed_work_closes_all_clones_without_an_automatic_reset() {
        let fence = ReadFence::default();
        let other = fence.clone();
        assert!(fence.ensure_available().is_ok());
        other.mark_uncertain();
        assert!(fence.ensure_available().is_err());
        assert!(other.is_uncertain());
        assert_eq!(fence.shutdown(), SourceShutdown::Unconfirmed);
    }
    #[test]
    fn a_timeout_is_an_answer_only_when_the_server_gave_it() {
        use culprit_model::error::{DatabaseCode, DatabaseFailure};
        let database = |code| Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, code);
        for (error, unknown) in [
            (database(None), true),
            (Error::new(ErrorCode::Timeout, "the caller stopped waiting"), true),
            (CollectionStop::CancellationUnconfirmed.error(), true),
            (database(Some(DatabaseCode::Number(1205))), false),
            (CollectionStop::TimedOut.error(), false),
            (Error::new(ErrorCode::QueryFailed, "refused"), false),
        ] {
            assert_eq!(shutdown_unknown(&error), unknown, "{error:?}");
        }
    }
    #[test]
    fn abandoned_or_unconfirmed_workers_close_admission() {
        for shutdown in [None, Some(SourceShutdown::Unconfirmed)] {
            let fence = ReadFence::default();
            let work = fence.start_work().unwrap();
            if let Some(shutdown) = shutdown {
                work.complete(shutdown);
            } else {
                drop(work);
            }
            assert!(fence.is_uncertain());
            assert!(fence.start_work().is_err());
        }
    }
    #[test]
    fn work_that_never_got_a_connection_leaves_admission_available() {
        use crate::ConnectionStep;
        for (reached, uncertain) in
            [(None, false), (Some(ConnectionStep::SigningIn), false), (Some(ConnectionStep::SettingUp), true)]
        {
            let (fence, connecting) = (ReadFence::default(), Connecting::to("db.example.com:3306"));
            let work = fence.start_connecting(&connecting).unwrap();
            if let Some(step) = reached {
                assert!(connecting.reached(step));
            }
            drop(work);
            assert_eq!(fence.is_uncertain(), uncertain, "{reached:?}");
            assert_eq!(connecting.reached(ConnectionStep::SettingUp), uncertain, "nothing follows its caller");
        }
    }
    #[test]
    fn a_confirmed_worker_never_clears_another_workers_uncertainty() {
        let fence = ReadFence::default();
        let first = fence.start_work().unwrap();
        let second = fence.start_work().unwrap();
        drop(first);
        second.complete(SourceShutdown::Quiescent);
        assert!(fence.is_uncertain());
    }
    #[test]
    fn confirmed_workers_leave_admission_available() {
        let fence = ReadFence::default();
        fence.start_work().unwrap().complete(SourceShutdown::Quiescent);
        assert!(fence.ensure_available().is_ok());
        assert_eq!(fence.shutdown(), SourceShutdown::Quiescent);
    }
}
