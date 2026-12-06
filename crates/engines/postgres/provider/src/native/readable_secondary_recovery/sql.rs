//! The provider supplies the original request receipt before binding its native selector.
use super::*;

pub(super) fn query(meta: &Metadata, focus: &ActivityKey) -> Result<String> {
    culprit_postgres_knowledge::secondary_recovery::recovery_query(
        meta.version,
        meta.standby,
        &meta.database_oid,
        meta.full_visibility,
        meta.replay_pause_access,
        focus,
    )
}
