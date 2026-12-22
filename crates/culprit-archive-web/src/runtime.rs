//! Both the standalone web server and embedded archive API need the same read-only services.

use std::sync::Arc;

pub(super) type BuiltinWarehouseReplay = culprit_warehouse::replay::ArchiveReplay<culprit_core::evidence::NativeRange>;
pub type EvidenceRuntime = culprit_warehouse::evidence::EvidenceRuntime<BuiltinWarehouseReplay>;

/// Register the shipped archive readers and their credential providers without resolving any credentials.
pub fn evidence_runtime(roster: Arc<culprit_model::Roster>) -> EvidenceRuntime {
    #[cfg(feature = "auth-aws")]
    let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> =
        Some(Arc::new(culprit_process::ProgramRunner::with_builder(|| {
            let home =
                std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(std::path::PathBuf::from);
            culprit_process::program::Cli::Aws.command(home.as_deref(), &[])
        })));
    #[cfg(not(feature = "auth-aws"))]
    let aws_runner = None;
    EvidenceRuntime::new(
        roster,
        BuiltinWarehouseReplay::default(),
        culprit_store_registry::builtin_store_registry(),
        culprit_store_registry::builtin_recovery_registry(),
    )
    .with_credential_providers(culprit_store_registry::builtin_credential_registry(aws_runner))
}
