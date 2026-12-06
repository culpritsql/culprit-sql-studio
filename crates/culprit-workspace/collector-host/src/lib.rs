//! Host bindings for collecting, recovering and analyzing native observations.
pub mod analytical;
pub mod capture;
mod collection_files;
pub mod delivery;
pub mod diagnostics;
pub mod fleet;
pub mod outbox;
pub mod qualifications;
mod record_verification;
pub mod service;
mod store_wiring;
pub mod synthesis;
pub mod verified_original;
pub use culprit_admission::durable_fs;
use culprit_collector::{blocking_state, failure, quarantine, record_file};

mod journal_open {
    pub use culprit_collector::journal_open::{
        CAPTURE_JOURNAL_FILENAME, RECOVERY_JOURNAL_FILENAME, SCHEDULE_JOURNAL_FILENAME, WalJournalConfig,
        check_connection, configure_wal, inspection_lock, open_writer, read_only,
    };

    #[cfg(test)]
    pub(crate) mod tests {
        pub use culprit_collector::journal_open::tests::{assert_wal_preserved, leave_abandoned_wal, sidecars};

        #[test]
        fn abandoned_journal_child() {
            culprit_collector::journal_open::tests::abandon_if_requested();
        }
    }
}
pub use culprit_collector::{health, lifecycle};

#[doc(hidden)]
pub mod capture_files {
    pub use culprit_collector::{capture_binding::SavedBindingSeal, collection_files::CaptureFiles};
}
