//! Export this engine's public declarations without recursively taking ownership of their dependencies.

use ts_rs::{Config, TS};

#[test]
fn export_engine_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_POSTGRES_FAMILY_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    crate::maintenance_progress::MaintenanceProgressSnapshot::<(), ()>::export(&config).unwrap();
    crate::maintenance_command::MaintenanceCommand::export(&config).unwrap();
    crate::activity_point::BackendSample::export(&config).unwrap();
}
