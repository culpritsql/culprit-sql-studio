//! Register portable posture checks against the shared admitted observation.

pub(super) mod audit_disabled;
pub(super) mod backup_retention_short;
pub(super) mod integrity_check_overdue;
pub(super) mod password_auth_enabled;
pub(super) mod public_endpoint;
pub(super) mod unencrypted_connections;

#[cfg(test)]
mod tests;
