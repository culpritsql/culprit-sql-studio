use super::*;
use culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::field;

#[test]
fn changing_the_owned_filename_preserves_native_parameters_and_exact_original_state() {
    let original = OriginalTarget {
        options: culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::TargetOptions::from_rows(
            vec![
                field("filename", r"C:\SQL logs\original's.xel"),
                field("max_file_size", "16"),
                field("max_rollover_files", "0"),
            ],
        )
        .unwrap(),
        directory: r"C:\SQL logs\".into(),
        running: false,
        dispatch_seconds: 120,
    };
    let installed = original.install_sql("/native/nonce.xel");
    assert!(installed.contains("SET filename=N'/native/nonce.xel',max_file_size=(16),max_rollover_files=(0)"));
    let restored = original.restore_sql();
    assert!(
        restored.contains(r"SET filename=N'C:\SQL logs\original''s.xel',max_file_size=(16),max_rollover_files=(0)")
    );
    assert!(restored.contains("MAX_DISPATCH_LATENCY=120 SECONDS"));
    assert!(!restored.contains("STATE=START"));
    let running = OriginalTarget { running: true, dispatch_seconds: 0, ..original };
    let resume = running.restore_sql();
    assert!(resume.contains("MAX_DISPATCH_LATENCY=INFINITE"));
    assert!(resume.contains("STATE=START"));
}
