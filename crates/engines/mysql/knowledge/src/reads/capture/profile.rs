//! Policy callbacks fence the same connection at the native acquisition boundaries.
use crate::reads::{Flavor, native::metadata::Metadata, session::SessionHost};
use culprit_model::Result;
use culprit_protocol::NativeReadContext;

pub trait CaptureProfile: Sync {
    fn verify_metadata(&self, metadata: &Metadata) -> Result<()>;
    fn bind_native(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()>;
    fn verify_final(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()>;
}

pub trait CaptureHost: SessionHost {
    fn profile(&self) -> Option<&dyn CaptureProfile>;
    fn check_profile(&self) -> Result<()>;
}

pub fn supported(flavor: Flavor, version: &str) -> bool {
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
