//! Durable source admission, native shutdown fencing, the rest of a source after a read, and recovery configuration.

mod admission;
pub mod disk;
pub mod durable_fs;
pub mod recovery_config;
mod rest;

pub use admission::{
    EqualLogins, SourceAdmission, SourceAdmissionScope, SourceGate, SourcePermit, Unfinished, UnfinishedRecord,
    UnreadableFile, observation_identity,
};
pub use culprit_protocol::{RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, SourceAdmissionStart};
pub use rest::{pool_charge, rest_after};
