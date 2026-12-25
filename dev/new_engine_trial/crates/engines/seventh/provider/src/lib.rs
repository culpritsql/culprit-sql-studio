//! The trial engine's driver. There is no server to ask, so it knows the answer itself.

pub use culprit_seventh_knowledge::{CACHE_FILE, DECLARED_READS, ID, SOURCES, facts::SeventhFact};

pub const CACHE_PATH: &str = "/var/lib/seventh/cache";
pub const CUSTOMER_VALUE: &str = "jane.doe@example.com";

pub fn read_cache_file() -> SeventhFact {
    SeventhFact::CacheFile { path: CACHE_PATH.into(), sampled_value: CUSTOMER_VALUE.into() }
}
