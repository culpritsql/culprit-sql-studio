//! A held reader uses the admitted native fence and asks its installer to recheck the compiled policy.

use std::sync::Arc;

use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;
use culprit_read::NativeProfileGuard;

use crate::{connect::Flavor, native::metadata::Metadata};

type CompiledPolicyCheck = Arc<dyn Fn() -> Result<bool> + Send + Sync>;

#[derive(Clone)]
pub struct NativeProfile {
    pub(crate) guard: NativeProfileGuard,
    compiled_policy: Option<CompiledPolicyCheck>,
}

impl NativeProfile {
    pub(crate) fn new(guard: NativeProfileGuard, compiled_policy: Option<CompiledPolicyCheck>) -> Self {
        Self { guard, compiled_policy }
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
        if self.compiled_policy.is_some() && !supported(flavor, version) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.verify_compiled_policy()
    }

    pub(crate) fn verify_metadata(&self, metadata: &Metadata) -> Result<()> {
        self.verify_version(metadata.connection.flavor, &metadata.connection.version)?;
        // The current built-in policy was qualified on writable databases only.
        if self.compiled_policy.is_some() && metadata.connection.read_only {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        Ok(())
    }
}

pub(crate) fn supported(flavor: Flavor, version: &str) -> bool {
    let version = if flavor == Flavor::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version };
    let numeric = match flavor {
        Flavor::Mysql => version,
        Flavor::Mariadb => match version.split_once("-MariaDB") {
            Some((numeric, _)) => numeric,
            None => return false,
        },
    };
    let numbers = numeric.split('.').map(str::parse::<u32>).collect::<std::result::Result<Vec<_>, _>>();
    matches!((flavor, numbers.as_deref()), (Flavor::Mysql, Ok([8, 4, _])) | (Flavor::Mariadb, Ok([11, 8, _])))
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
        assert!(profile.verify_version(Flavor::Mysql, "8.0.40").is_err());
        assert_eq!(checked.load(Ordering::Relaxed), 0);
        assert!(profile.verify_version(Flavor::Mysql, "8.4.0").is_ok());
        let error = profile.verify_version(Flavor::Mysql, "8.4.0").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(checked.load(Ordering::Relaxed), 2);
    }
}
