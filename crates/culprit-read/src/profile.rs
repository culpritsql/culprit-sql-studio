//! Keep a previously admitted read bound to the same authority and native connection.
use culprit_model::{Error, ObservationBounds, Result};
use culprit_protocol::{CollectionStop, NativeReadContext};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// The selected registration has already admitted the request. Its original approval remains
/// responsible for revocation and for authenticating the native execution context.
pub trait NativeProfileApproval: Send + Sync {
    fn approval_is_active(&self) -> bool;
    fn matches_native_context(&self, context: &NativeReadContext) -> bool;
}

#[derive(Clone)]
pub struct NativeProfileGuard {
    admission: Arc<dyn NativeProfileApproval>,
    binding: Arc<Mutex<Option<NativeBinding>>>,
    refused: Arc<AtomicBool>,
    observed_generation: Arc<AtomicU64>,
}
struct NativeBinding {
    context: NativeReadContext,
    connection_generation: u64,
}
impl NativeProfileGuard {
    pub fn new(admission: Arc<dyn NativeProfileApproval>) -> Self {
        Self {
            admission,
            binding: Arc::new(Mutex::new(None)),
            refused: Arc::new(AtomicBool::new(false)),
            observed_generation: Arc::new(AtomicU64::new(0)),
        }
    }
    fn refuse(&self) -> Error {
        self.refused.store(true, Ordering::Release);
        changed()
    }
    pub fn observed_generation(&self) -> Option<u64> {
        match self.observed_generation.load(Ordering::Acquire) {
            0 => None,
            generation => Some(generation),
        }
    }
    /// Authority discovery can precede native binding; revocation is still checked before login and SET.
    pub fn ensure_active(&self) -> Result<()> {
        if self.refused.load(Ordering::Acquire) || !self.admission.approval_is_active() {
            Err(self.refuse())
        } else {
            Ok(())
        }
    }
    /// The existing original native authority must bind the held socket before any population query.
    pub fn bind_native(&self, context: &NativeReadContext, connection_generation: Option<u64>) -> Result<()> {
        self.ensure_active()?;
        let generation = connection_generation.filter(|generation| *generation > 0).ok_or_else(|| self.refuse())?;
        if !self.admission.matches_native_context(context) {
            return Err(self.refuse());
        }
        let mut binding = self.binding.lock().map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
        if binding.is_some() {
            return Err(self.refuse());
        }
        self.observed_generation.store(generation, Ordering::Release);
        *binding = Some(NativeBinding { context: context.clone(), connection_generation: generation });
        Ok(())
    }
    /// A settled/retired socket cannot be silently replaced after the original authority was bound.
    pub fn check_connection(&self, connection_generation: Option<u64>) -> Result<()> {
        self.ensure_active()?;
        if let Some(generation) = connection_generation.filter(|generation| *generation > 0) {
            let previous = self.observed_generation.load(Ordering::Acquire);
            if previous == 0 {
                self.observed_generation.store(generation, Ordering::Release);
            } else if previous != generation {
                return Err(self.refuse());
            }
        }
        let binding = self.binding.lock().map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
        if let Some(binding) = binding.as_ref()
            && (connection_generation != Some(binding.connection_generation)
                || !self.admission.matches_native_context(&binding.context))
        {
            return Err(self.refuse());
        }
        Ok(())
    }
    /// The source's existing final witness remains mandatory; matching old profile names is insufficient.
    pub fn verify_final(&self, context: &NativeReadContext, connection_generation: Option<u64>) -> Result<()> {
        self.check_connection(connection_generation)?;
        if !self.admission.matches_native_context(context) {
            return Err(self.refuse());
        }
        let binding = self.binding.lock().map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
        let binding = binding.as_ref().ok_or_else(|| self.refuse())?;
        if binding.context.target != context.target
            || binding.context.partition != context.partition
            || binding.context.database_writable != context.database_writable
            || binding.context.observed_from != context.observed_from
            || ObservationBounds::new(&binding.context.observed_until, &context.observed_until).is_none()
        {
            return Err(self.refuse());
        }
        Ok(())
    }
}

impl culprit_protocol::text_query::ReadBinding for NativeProfileGuard {
    fn ensure_active(&self) -> Result<()> {
        self.ensure_active()
    }
    fn bind_native(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.bind_native(context, generation)
    }
    fn verify_final(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.verify_final(context, generation)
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
