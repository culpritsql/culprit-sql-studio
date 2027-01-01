//! Keep a previously admitted read bound to the same authority and native connection.
mod admission;
mod source;
pub use admission::{ProfileSelection, SourceProfileAdmission};
pub use source::{ProfileDomain, bind_profiled_source};

use culprit_model::{Error, ObservationBounds, Result, coverage::UnplacedAnswer, error::SourceRefusal, locate_error};
use culprit_protocol::{CollectionStop, NativeReadContext};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};

/// The selected registration has already admitted the request. Its original approval remains
/// responsible for revocation and for authenticating the native execution context.
pub trait NativeProfileApproval: Send + Sync {
    fn approval_is_active(&self) -> bool;
    /// Whether it holds for this run of this server. A server that hides a part of that never matches.
    fn matches_native_context(&self, context: &NativeReadContext) -> bool;
    /// Whether it holds for a server that hides one part of who it is, because the login lacks a right.
    fn spares_hidden_part(&self, _: &NativeReadContext) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct NativeProfileGuard {
    state: Arc<ReadAuthority>,
}

struct ReadAuthority {
    admission: Arc<dyn NativeProfileApproval>,
    refused: AtomicBool,
    generation: OnceLock<u64>,
    binding: OnceLock<BoundServer>,
    ended: OnceLock<Error>,
}

/// Who answers a read, and why the server hid a part of that.
struct BoundServer {
    context: NativeReadContext,
    hidden: Option<UnplacedAnswer>,
}

impl NativeProfileGuard {
    pub fn new(admission: Arc<dyn NativeProfileApproval>) -> Self {
        let state = ReadAuthority {
            admission,
            refused: AtomicBool::new(false),
            generation: OnceLock::new(),
            binding: OnceLock::new(),
            ended: OnceLock::new(),
        };
        Self { state: Arc::new(state) }
    }

    fn refuse(&self) -> Error {
        self.refuse_as(changed())
    }

    /// The approval doesn't cover the target, member or role that this read observed.
    fn refuse_context(&self) -> Error {
        self.refuse_server(None)
    }

    /// If the server hides the part that is missing, that is the reason, and not that anything changed.
    fn refuse_server(&self, hidden: Option<&UnplacedAnswer>) -> Error {
        let reason = hidden.map_or_else(changed, |answer| SourceRefusal::hidden_server(answer).into_error());
        self.refuse_as(locate_error!(reason, "capture.context.approved"))
    }

    /// An engine says why a part of its server is missing. If a right would show it, the rest is proof enough. A server that
    /// just doesn't say it can be any server.
    fn covers(&self, server: &NativeReadContext, hidden: Option<&UnplacedAnswer>) -> bool {
        match hidden {
            None => self.state.admission.matches_native_context(server),
            Some(answer) => answer.right.is_some() && self.state.admission.spares_hidden_part(server),
        }
    }

    fn refuse_as(&self, reason: Error) -> Error {
        self.state.refused.store(true, Ordering::Release);
        self.state.ended.get().cloned().unwrap_or(reason)
    }

    /// The held session is gone. Every later check then reports what ended it, not only that it changed.
    pub fn session_ended(&self, cause: &Error) {
        if !self.state.refused.load(Ordering::Acquire) {
            self.state.ended.get_or_init(|| cause.clone());
        }
    }

    pub fn observed_generation(&self) -> Option<u64> {
        self.state.generation.get().copied()
    }

    fn observe_generation(&self, generation: u64) -> Result<()> {
        if generation == 0 || *self.state.generation.get_or_init(|| generation) != generation {
            return Err(self.refuse());
        }
        Ok(())
    }

    /// Authority discovery can precede native binding; revocation is still checked before login and SET.
    pub fn ensure_active(&self) -> Result<()> {
        if self.state.refused.load(Ordering::Acquire) || !self.state.admission.approval_is_active() {
            Err(self.refuse())
        } else {
            Ok(())
        }
    }
    /// The existing original native authority must bind the held socket before any population query.
    pub fn bind_native(&self, context: &NativeReadContext, connection_generation: Option<u64>) -> Result<()> {
        self.bind_server(context, None, connection_generation)
    }

    /// Like [`Self::bind_native`], for a server that hides a part of who it is.
    pub fn bind_server(
        &self,
        context: &NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        connection_generation: Option<u64>,
    ) -> Result<()> {
        self.ensure_active()?;
        self.observe_generation(connection_generation.ok_or_else(|| self.refuse())?)?;
        let hidden = hidden.filter(|_| !context.partition.is_qualified());
        if !self.covers(context, hidden) {
            return Err(self.refuse_server(hidden));
        }
        let server = BoundServer { context: context.clone(), hidden: hidden.cloned() };
        self.state.binding.set(server).map_err(|_| self.refuse())
    }

    /// A binding lasts for one read, so a source starts with a guard nobody has bound.
    fn ensure_unbound(&self) -> Result<()> {
        if self.state.binding.get().is_some() { Err(self.refuse()) } else { self.ensure_active() }
    }

    /// Bind the context that a finished description names. A read that bound its approval before its first row
    /// keeps that binding, and must have described the same context.
    fn bind_described(&self, context: &NativeReadContext, hidden: Option<&UnplacedAnswer>) -> Result<()> {
        if self.state.binding.get().is_some() {
            self.verify_server(context, hidden, self.observed_generation())
        } else {
            self.bind_server(context, hidden, self.observed_generation())
        }
    }

    /// The session can be absent before discovery. After that, losing it invalidates the read.
    pub fn check_connection(&self, connection_generation: Option<u64>) -> Result<()> {
        self.ensure_active()?;
        match connection_generation {
            Some(generation) => self.observe_generation(generation)?,
            None if self.observed_generation().is_some() => return Err(self.refuse()),
            None => return Ok(()),
        }
        if let Some(BoundServer { context, hidden }) = self.state.binding.get()
            && !self.covers(context, hidden.as_ref())
        {
            return Err(self.refuse());
        }
        Ok(())
    }

    /// Population and completion calls require a live, bound reader. Discovery alone cannot admit data.
    pub fn checked_binding(&self) -> Result<&NativeReadContext> {
        self.check_connection(self.observed_generation())?;
        self.bound().ok_or_else(|| self.refuse())
    }

    /// Who answers this read, once it has bound its approval.
    fn bound(&self) -> Option<&NativeReadContext> {
        self.state.binding.get().map(|server| &server.context)
    }

    /// The source's existing final witness remains mandatory; matching old profile names is insufficient.
    pub fn verify_final(&self, context: &NativeReadContext, connection_generation: Option<u64>) -> Result<()> {
        self.verify_server(context, None, connection_generation)
    }

    /// Like [`Self::verify_final`]. `hidden` says why the server says less about itself than at the start of the read.
    pub fn verify_server(
        &self,
        context: &NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        connection_generation: Option<u64>,
    ) -> Result<()> {
        self.check_connection(connection_generation)?;
        let BoundServer { context: binding, hidden: hidden_before } =
            self.state.binding.get().ok_or_else(|| self.refuse())?;
        if binding.partition.is_qualified() && !context.partition.is_qualified() {
            return Err(self.refuse_server(hidden));
        }
        if !self.covers(context, hidden_before.as_ref()) {
            return Err(self.refuse_context());
        }
        if binding.target != context.target
            || binding.partition != context.partition
            || binding.database_writable != context.database_writable
            || binding.observed_from != context.observed_from
            || ObservationBounds::new(&binding.observed_until, &context.observed_until).is_none()
        {
            return Err(self.refuse_context());
        }
        Ok(())
    }
}

impl culprit_protocol::text_query::ReadBinding for NativeProfileGuard {
    fn ensure_active(&self) -> Result<()> {
        self.ensure_active()
    }
    fn check_connection(&self, generation: Option<u64>) -> Result<()> {
        self.check_connection(generation)
    }
    fn bind_server(
        &self,
        context: &NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        generation: Option<u64>,
    ) -> Result<()> {
        self.bind_server(context, hidden, generation)
    }
    fn verify_server(
        &self,
        context: &NativeReadContext,
        hidden: Option<&UnplacedAnswer>,
        generation: Option<u64>,
    ) -> Result<()> {
        self.verify_server(context, hidden, generation)
    }
}

fn changed() -> Error {
    CollectionStop::SourceChanged.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    struct ToggleApproval(Arc<AtomicBool>);

    impl NativeProfileApproval for ToggleApproval {
        fn approval_is_active(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }

        fn matches_native_context(&self, _context: &NativeReadContext) -> bool {
            true
        }
    }

    fn context() -> NativeReadContext {
        NativeReadContext {
            target: CollectionTarget::Database(DatabaseIdentity::server(
                EngineId::from_static("mssql"),
                "sample",
                "fixture.invalid",
                1433,
                None,
            )),
            partition: SourcePartition::Target,
            database_writable: Some(true),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        }
    }

    #[test]
    fn discovery_pins_one_connection_before_binding_in_every_guard_clone() {
        for next in [None, Some(0), Some(2)] {
            let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(Arc::new(AtomicBool::new(true)))));
            let reader: &dyn culprit_protocol::text_query::ReadBinding = &guard;
            reader.check_connection(None).unwrap();
            reader.check_connection(Some(1)).unwrap();
            let witness = guard.clone();
            let error = witness.bind_native(&context(), next).unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            assert_eq!(guard.observed_generation(), Some(1));
            assert!(reader.ensure_active().is_err());
        }
    }

    #[test]
    fn discovery_without_a_binding_cannot_start_population_or_complete_the_read() {
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(Arc::new(AtomicBool::new(true)))));
        guard.check_connection(Some(7)).unwrap();
        let reader = guard.clone();
        let error = reader.checked_binding().unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(guard.bind_native(&context(), Some(7)).is_err());
    }

    #[test]
    fn losing_the_held_session_fences_discovery_and_final_observation() {
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(Arc::new(AtomicBool::new(true)))));
        let reader: &dyn culprit_protocol::text_query::ReadBinding = &guard;
        reader.check_connection(Some(7)).unwrap();
        reader.bind_native(&context(), Some(7)).unwrap();
        assert_eq!(guard.checked_binding().unwrap(), &context());
        reader.verify_final(&context(), Some(7)).unwrap();
        let error = reader.check_connection(None).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(reader.verify_final(&context(), Some(7)).is_err());
        assert!(guard.checked_binding().is_err());
    }

    #[test]
    fn a_session_that_ended_reports_its_first_cause_in_every_later_check() {
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(Arc::new(AtomicBool::new(true)))));
        guard.check_connection(Some(7)).unwrap();
        guard.clone().session_ended(&CollectionStop::RowLimit.error());
        guard.session_ended(&CollectionStop::TimedOut.error());
        for refused in [guard.check_connection(None), guard.ensure_active(), guard.checked_binding().map(|_| ())] {
            assert_eq!(CollectionStop::from_error(&refused.unwrap_err()), CollectionStop::RowLimit);
        }

        let revoked = Arc::new(AtomicBool::new(false));
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(revoked)));
        assert!(guard.ensure_active().is_err());
        guard.session_ended(&CollectionStop::RowLimit.error());
        let refused = guard.ensure_active().unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged, "revoked before it ended");
    }

    #[test]
    fn ensure_active_latches_retirement_even_if_underlying_approval_reactivates() {
        let active = Arc::new(AtomicBool::new(true));
        let guard = NativeProfileGuard::new(Arc::new(ToggleApproval(active.clone())));
        assert!(guard.ensure_active().is_ok());

        active.store(false, Ordering::Release);
        assert_eq!(CollectionStop::from_error(&guard.ensure_active().unwrap_err()), CollectionStop::SourceChanged);

        active.store(true, Ordering::Release);
        assert_eq!(CollectionStop::from_error(&guard.ensure_active().unwrap_err()), CollectionStop::SourceChanged);
        assert_eq!(
            CollectionStop::from_error(&guard.bind_native(&context(), Some(1)).unwrap_err()),
            CollectionStop::SourceChanged
        );
        assert_eq!(
            CollectionStop::from_error(&guard.check_connection(Some(1)).unwrap_err()),
            CollectionStop::SourceChanged
        );
    }
}
