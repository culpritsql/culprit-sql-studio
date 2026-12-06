//! Explicit nonce-owned SQL Server actors for Engine native acceptance; no Collector dependency.
//! The existing page fixture retains the database, gate, worker handles and all failure cleanup.
pub use crate::activity::page_targets::native_tests::ag_redo_blocking::{
    AG_REDO_STREAM_ROWS, AG_SECONDARY_READER_APP, AgRedoBlockingFixture, run_ag_redo_blocking_case,
    save_ag_redo_blocking_receipt,
};
pub use crate::activity::page_targets::native_tests::output_retention::{
    OUTPUT_APPLICATION, OUTPUT_STREAM_ROWS, OUTPUT_WAITER_APPLICATION, OutputRetentionFixture,
    run_output_retention_case, save_output_retention_receipt,
};
pub use crate::activity::page_targets::native_tests::parallel_operator_profile::{
    PARALLEL_APPLICATION, PARALLEL_MATCHING_ROWS, ParallelOperatorFixture, run_parallel_operator_case,
    save_parallel_operator_receipt,
};
pub use crate::activity::page_targets::native_tests::serial_input_profile::{
    APPLICATION, FIXTURE_DISPATCH_CAP, INPUT_ROWS, SerialInputFixture, SourceEndpoint, run_serial_tvp_case,
    save_native_observation, save_native_receipt,
};
pub use crate::activity::page_targets::native_tests::worker_starvation_native::{
    StarvationBurstStart, WORKER_LOCK_WAITER_APP, WORKER_PARALLEL_APP, WorkerStarvationFixture,
    run_worker_starvation_case, save_worker_starvation_receipt,
};
pub use crate::conn::{configured_ca_extends_system_roots, parsed_tls_mode, parsed_tls_verification};

pub use crate::relational_inputs::native_tests::psp::{
    PspAcceptanceHost, PspPopulations, PspVariant, run_psp_acceptance,
};

pub use crate::activity::memory::native_tests::run_scalar_grant_archive;
pub use crate::relational_inputs::native_tests::scalar::grant_archive::{
    ScalarGrantArchive, ScalarGrantComparison, ScalarGrantPoint, ScalarGrantWait, scalar_grant_future_sizes,
};

pub use crate::test_support::save_cost_receipt;

/// Run the actual statement adapter against a fake TDS peer on loopback in a debug/test build.
pub fn loopback_statement_provider(port: u16) -> crate::MssqlProvider {
    let host = std::net::Ipv4Addr::LOCALHOST.to_string();
    let mut config = tiberius::Config::new();
    config.host(&host);
    config.port(port);
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    crate::MssqlProvider {
        endpoint_host: host,
        endpoint_port: port,
        environment: culprit_model::Environment::Development,
        pool: std::sync::Arc::new(crate::Pool::new(config, None)),
    }
}
