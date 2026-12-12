//! Host bindings for collecting, recovering and analyzing native observations.
pub mod analytical;
pub mod capture;
mod collection_files;
pub mod delivery;
pub mod diagnostics;
pub mod file_store;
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
        pub use culprit_collector::journal_open::tests::{assert_wal_preserved, sidecars};
        use std::path::Path;

        #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
        pub fn leave_abandoned_wal(path: &Path, version: u32) {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "journal_open::tests::abandoned_journal_child"])
                .env(culprit_collector::journal_open::tests::CRASH_PATH, path)
                .env(culprit_collector::journal_open::tests::CRASH_FORMAT, version.to_string())
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(73), "{}", String::from_utf8_lossy(&child.stdout));
        }

        #[test]
        fn abandoned_journal_child() {
            culprit_collector::journal_open::tests::abandon_if_requested();
        }
    }
}
pub use culprit_collector::{health, lifecycle};

#[doc(hidden)]
pub mod capture_files {
    #[cfg(feature = "test-support")]
    pub use culprit_collector::collection_files::MAX_MANIFEST_BYTES;
    pub use culprit_collector::{capture_binding::SavedBindingSeal, collection_files::CaptureFiles};
}
