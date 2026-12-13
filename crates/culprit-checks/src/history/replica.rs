//! A replica only observes local reads. The owner declares whether it also misses replayed writes.

use culprit_model::{Capability, MissingCapability, ServerInfo, i18n::MessageValue, message};

/// Withhold index usage and mark the unavailable capability with the recorded replica role.
pub fn withhold_usage(server: &mut ServerInfo, role: &str) {
    server.capabilities.retain(|c| *c != Capability::IndexUsage);
    server.missing.retain(|m| m.capability != Capability::IndexUsage);
    // These are wire values, never localized descriptions.
    let role = match role {
        "standby" => "standby",
        "readable-secondary" => "secondary",
        _ => "replica",
    };
    server.missing.push(
        MissingCapability::new(
            Capability::IndexUsage,
            message!("engine.history.replica.reason", role = MessageValue::keyword(role)),
        )
        .with_fix(message!("engine.history.replica.fix")),
    );
}
