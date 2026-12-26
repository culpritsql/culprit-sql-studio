//! Durable source admission, native shutdown fencing and recovery configuration.

mod admission;
pub mod disk;
pub mod durable_fs;
pub mod recovery_config;

pub use admission::{
    EqualLogins, SourceAdmission, SourceAdmissionScope, SourceGate, SourcePermit, Unfinished, UnfinishedRecord,
    UnreadableFile, observation_identity,
};
pub use culprit_protocol::{RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, SourceAdmissionStart};
