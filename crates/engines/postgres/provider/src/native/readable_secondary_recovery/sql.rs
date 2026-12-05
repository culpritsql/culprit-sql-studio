//! The provider supplies the original request receipt before binding its native selector.
use super::*;

pub(super) fn query(meta: &Metadata, focus: &ActivityRequestFocus) -> Result<String> {
    if !focus.is_readable_secondary_recovery_focus() {
        return Err(invalid());
    }
    culprit_postgres_knowledge::secondary_recovery::recovery_query(
        meta.version,
        meta.standby,
        &meta.database_oid,
        meta.full_visibility,
        meta.replay_pause_access,
        &focus.original.key,
    )
}
