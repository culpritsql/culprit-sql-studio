//! Register portable posture checks against the shared admitted observation.

mod audit_disabled;
mod backup_retention_short;
mod integrity_check_overdue;
mod password_auth_enabled;
mod public_endpoint;
mod unencrypted_connections;

#[cfg(test)]
mod tests;

pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &public_endpoint::PublicEndpointCheck,
    &unencrypted_connections::UnencryptedConnectionsCheck,
    &password_auth_enabled::PasswordAuthEnabledCheck,
    &audit_disabled::AuditDisabledCheck,
    &backup_retention_short::BackupRetentionShortCheck,
    &integrity_check_overdue::IntegrityCheckOverdueCheck,
];
