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
    pub use culprit_collector::journal_open::CAPTURE_JOURNAL_FILENAME;
    #[cfg(test)]
    pub(crate) mod tests {
        pub use culprit_collector::journal_open::tests::{assert_wal_preserved, sidecars};
        use std::path::Path;

        pub async fn leave_abandoned_wal(path: &Path, version: u32) {
            crate::collector::run_crash_case(module_path!(), "abandoned_journal_child", |child| {
                child
                    .env(culprit_collector::journal_open::tests::CRASH_PATH, path)
                    .env(culprit_collector::journal_open::tests::CRASH_FORMAT, version.to_string());
            })
            .await;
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

/// Run exactly one crash fixture in this binary, isolated from caller configuration.
#[cfg(test)]
async fn run_crash_case(module: &str, name: &str, prepare: impl FnOnce(&mut culprit_process::Command)) {
    const DURABLE_BOUNDARY_EXIT: i32 = 73;
    const TEST_LINKER_ENV: &[&str] = &["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"];
    let (_, module) = module.split_once("::").expect("child fixture is inside the collector module");
    let case = format!("{module}::{name}");
    let home = tempfile::tempdir().unwrap();
    let mut child = culprit_process::command_with_env_sets(
        std::env::current_exe().unwrap(),
        &[culprit_process::BASE_ENV, TEST_LINKER_ENV],
    );
    child.args(["--exact", &case, "--nocapture"]).env("CULPRIT_HOME", home.path()).env("CULPRIT_KEYCHAIN", "off");
    prepare(&mut child);
    let output = culprit_process::run_output(child).await.unwrap();
    assert_eq!(
        output.status.code(),
        Some(DURABLE_BOUNDARY_EXIT),
        "{case} did not reach its durable boundary: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
