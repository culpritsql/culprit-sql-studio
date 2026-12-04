//! Configuration and registered reader construction for source-free warehouse and recovery reads.
pub mod evidence;
pub mod profiles;
pub use culprit_admission::recovery_config;
pub use profiles::{ConfiguredCredentials, CredentialProfile};
