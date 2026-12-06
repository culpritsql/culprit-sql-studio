//! Source-owned safety for bounded native metadata readers, distinct from measured target cost.
#[cfg(test)]
use crate::{connect::Flavor, native_profile::supported};
#[cfg(test)]
use culprit_core::{Result, telemetry::*};
use culprit_model::plan::digest;
pub fn compiled_read_signature() -> String {
    let parts = [
        include_str!("../Cargo.toml"),
        include_str!("../../../../../Cargo.lock"),
        include_str!("builtin_safety.rs"),
        include_str!("connect.rs"),
        include_str!("read.rs"),
        include_str!("read/accounting.rs"),
        include_str!("read/same_connection.rs"),
        include_str!("read/owned.rs"),
        include_str!("cancellation.rs"),
        include_str!("rows.rs"),
        include_str!("probe.rs"),
        include_str!("native/mod.rs"),
        include_str!("native_profile.rs"),
        include_str!("../../../../culprit-read/src/profile.rs"),
        include_str!("native/instance.rs"),
        include_str!("telemetry/mod.rs"),
        include_str!("telemetry/settings_profile.rs"),
        include_str!("telemetry/snapshot_io.rs"),
        include_str!("../../../../culprit-read/src/capture.rs"),
        include_str!("../../../../culprit-read/src/capture_buffer.rs"),
        include_str!("../../../../culprit-read/src/paged_capture.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/paged.rs"),
        include_str!("../../knowledge/src/read_request.rs"),
        include_str!("../../knowledge/src/paged_capture.rs"),
        include_str!("../../knowledge/src/blocking_capture.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/frozen.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/mysql.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/snapshot.rs"),
        include_str!("../../../../culprit-protocol/src/event_history.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/snapshot_acquisition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/context.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/mysql.rs"),
        include_str!("native/settings.rs"),
        include_str!("../../knowledge/src/settings.rs"),
        include_str!("native/operational.rs"),
        include_str!("../../knowledge/src/operations.rs"),
        include_str!("../../knowledge/src/replication.rs"),
        include_str!("../../knowledge/src/replication_trends.rs"),
        include_str!("../../knowledge/src/incidents.rs"),
        include_str!("native/scheduled_events.rs"),
        include_str!("../../knowledge/src/jobs.rs"),
        include_str!("../../knowledge/src/jobs/sql.rs"),
        include_str!("../../knowledge/src/jobs/evidence.rs"),
        include_str!("telemetry/recipes.rs"),
        include_str!("native/activity.rs"),
        include_str!("native/activity/payload.rs"),
        include_str!("native/metadata.rs"),
        include_str!("native/local_context.rs"),
        include_str!("native/locks.rs"),
        include_str!("native/locks/selected.rs"),
        include_str!("native/locks/metadata_context.rs"),
        include_str!("telemetry/blocking/metadata_context.rs"),
        include_str!("../../knowledge/src/metadata_locks.rs"),
        include_str!("telemetry/activity.rs"),
        include_str!("telemetry/blocking.rs"),
        include_str!("telemetry/blocking/participants.rs"),
        include_str!("telemetry/blocking/edges.rs"),
        include_str!("deadlocks.rs"),
        include_str!("telemetry/events.rs"),
        include_str!("progress.rs"),
        include_str!("progress/native.rs"),
        include_str!("../../knowledge/src/activity.rs"),
        include_str!("../../knowledge/src/session_context.rs"),
        include_str!("../../knowledge/src/request_work.rs"),
    ];
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u64).to_le_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    digest(&bytes)
}
#[cfg(test)]
pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(culprit_core::read_adapter::mysql_catalog_verifies(policy, &crate::telemetry_recipes()))
}
#[cfg(test)]
pub(crate) fn native_profile(
    approved: culprit_core::read_adapter::SourceProfileGuard,
) -> crate::native_profile::NativeProfile {
    use std::sync::Arc;

    let compiled_policy = approved
        .builtin_policy()
        .cloned()
        .map(|policy| Arc::new(move || verify(&policy)) as Arc<dyn Fn() -> Result<bool> + Send + Sync>);
    crate::native_profile::NativeProfile::new(approved.native_guard(), compiled_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_profile_admits_only_the_supported_release_families() {
        for (flavor, version) in [
            (Flavor::Mysql, "8.4.6"),
            (Flavor::Mariadb, "11.8.9-MariaDB-ubu2404"),
            (Flavor::Mariadb, "5.5.5-11.8.3-MariaDB"),
        ] {
            assert!(supported(flavor, version));
        }
        for (flavor, version) in [
            (Flavor::Mysql, "8.0.42"),
            (Flavor::Mysql, "9.0.1"),
            (Flavor::Mysql, "8.4.1-1"),
            (Flavor::Mariadb, "11.4.9-MariaDB"),
            (Flavor::Mariadb, "11.8.9"),
            (Flavor::Mysql, "8.4"),
            (Flavor::Mysql, ""),
        ] {
            assert!(!supported(flavor, version));
        }
    }
}
