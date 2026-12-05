//! Project qualified posture observations into the portable diagnoses.

use crate::SnapshotDraft as Snapshot;
use culprit_checks::posture::{Measurements, PostureInput};
use culprit_model::SnapshotBase;

fn project<'a>(snapshot: &Snapshot, base: &'a SnapshotBase) -> PostureInput<'a> {
    PostureInput::bind(
        base,
        snapshot.posture().map(|posture| Measurements {
            public_network_access: posture.public_network_access,
            tls_enforced: posture.tls_enforced,
            unencrypted_sessions: posture.unencrypted_sessions,
            min_tls_version: posture.min_tls_version.clone(),
            password_auth_enabled: posture.password_auth_enabled,
            auditing_enabled: posture.auditing_enabled,
            backup_retention_days: posture.backup_retention_days,
            last_full_backup_days: posture.last_full_backup_days,
            last_integrity_check_days: posture.last_integrity_check_days,
        }),
    )
}

mod audit_disabled;
mod backup_retention_short;
mod integrity_check_overdue;
mod password_auth_enabled;
mod public_endpoint;
mod unencrypted_connections;

#[cfg(test)]
mod tests;

pub(crate) const CHECKS: &[super::BuiltinCheck] = &{
    use super::BuiltinCheck::Kit;
    [
        Kit(&public_endpoint::PublicEndpointCheck),
        Kit(&unencrypted_connections::UnencryptedConnectionsCheck),
        Kit(&password_auth_enabled::PasswordAuthEnabledCheck),
        Kit(&audit_disabled::AuditDisabledCheck),
        Kit(&backup_retention_short::BackupRetentionShortCheck),
        Kit(&integrity_check_overdue::IntegrityCheckOverdueCheck),
    ]
};

pub(crate) fn portable<'a>(snapshot: &Snapshot, base: &'a SnapshotBase) -> Vec<Box<dyn culprit_check_kit::Check + 'a>> {
    let input = project(snapshot, base);
    vec![
        Box::new(public_endpoint::bind(input.clone())),
        Box::new(unencrypted_connections::bind(input.clone())),
        Box::new(password_auth_enabled::bind(input.clone())),
        Box::new(audit_disabled::bind(input.clone())),
        Box::new(backup_retention_short::bind(input.clone())),
        Box::new(integrity_check_overdue::bind(input)),
    ]
}
