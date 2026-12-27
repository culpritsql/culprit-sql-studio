//! A held reader uses the admitted native fence and asks its installer to recheck the compiled policy.

use std::sync::Arc;

use culprit_model::{Result, error::SourceRefusal};
use culprit_protocol::CollectionStop;
use culprit_read::NativeProfileGuard;

use crate::{connect::Flavor, native::metadata::Metadata};

type CompiledPolicyCheck = Arc<dyn Fn() -> Result<bool> + Send + Sync>;

#[derive(Clone)]
pub struct NativeProfile {
    pub(crate) guard: NativeProfileGuard,
    compiled_policy: Option<CompiledPolicyCheck>,
    approved: Releases,
}

impl NativeProfile {
    pub(crate) fn new(guard: NativeProfileGuard, compiled_policy: Option<CompiledPolicyCheck>) -> Self {
        Self { guard, compiled_policy, approved: measured::NONE }
    }

    /// The releases that the policy covers for the read that this profile admits.
    pub(crate) fn approved_for(self, approved: Releases) -> Self {
        Self { approved, ..self }
    }

    pub fn builtin(guard: NativeProfileGuard, verify: impl Fn() -> Result<bool> + Send + Sync + 'static) -> Self {
        Self::new(guard, Some(Arc::new(verify)))
    }

    pub(crate) fn verify_compiled_policy(&self) -> Result<()> {
        if let Some(verify) = &self.compiled_policy
            && !verify()?
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    pub(crate) fn verify_version(&self, flavor: Flavor, version: &str) -> Result<()> {
        if self.compiled_policy.is_some() {
            check_release(self.approved, flavor, version)?;
        }
        self.verify_compiled_policy()
    }

    pub(crate) fn verify_metadata(&self, metadata: &Metadata) -> Result<()> {
        self.verify_version(metadata.connection.flavor, &metadata.connection.version)?;
        // The current built-in policy was qualified on writable databases only.
        if self.compiled_policy.is_some() && metadata.connection.read_only {
            return Err(SourceRefusal::ReadOnly.into_error());
        }
        Ok(())
    }
}

use crate::connect::Connector;
use culprit_mysql_knowledge::reads::capture::profile::{
    CaptureHost, CaptureProfile, Releases, check_release, measured,
};
use culprit_protocol::NativeReadContext;

impl CaptureProfile for NativeProfile {
    fn verify_metadata(&self, metadata: &Metadata) -> Result<()> {
        NativeProfile::verify_metadata(self, metadata)
    }
    fn bind_native(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.guard.bind_native(context, generation)
    }
    fn verify_final(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        self.guard.verify_final(context, generation)
    }
}
impl CaptureHost for Connector {
    fn profile(&self) -> Option<&dyn CaptureProfile> {
        self.profile().map(|profile| profile as &dyn CaptureProfile)
    }
    fn check_profile(&self) -> Result<()> {
        Connector::check_profile(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::NativeReadContext;
    use culprit_read::NativeProfileApproval;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Original;

    impl NativeProfileApproval for Original {
        fn approval_is_active(&self) -> bool {
            true
        }

        fn matches_native_context(&self, _: &NativeReadContext) -> bool {
            true
        }
    }

    #[test]
    fn version_refusal_precedes_rechecking_the_installed_policy() {
        let checked = Arc::new(AtomicUsize::new(0));
        let profile = NativeProfile::new(
            NativeProfileGuard::new(Arc::new(Original)),
            Some(Arc::new({
                let checked = checked.clone();
                move || Ok(checked.fetch_add(1, Ordering::Relaxed) == 0)
            })),
        );
        assert!(
            profile.verify_version(Flavor::Mysql, "8.4.0").is_err(),
            "a profile covers no release before its read is known"
        );
        let profile = profile.approved_for(measured::EVERY);
        let refused = profile.verify_version(Flavor::Mysql, "9.1.0").unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable);
        assert!(refused.diagnostic().unwrap().refusal.is_some());
        assert_eq!(checked.load(Ordering::Relaxed), 0);
        assert!(profile.verify_version(Flavor::Mysql, "8.4.0").is_ok());
        let error = profile.verify_version(Flavor::Mysql, "8.4.0").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(checked.load(Ordering::Relaxed), 2);
    }
}
