//! Query Store native incarnation and logical namespace policy, independent of counter lifetimes.
use culprit_model::{Counter, Result, identity::NativeQueryIdentity, locate_error, plan::digest, time::canonical_time};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};

/// Query Store's logical namespace needs no invented acquisition context from a runtime interval.
pub fn query_store_database_namespace(target: &CollectionTarget, partition: &SourcePartition) -> Option<String> {
    let database = target.database()?;
    (*partition == SourcePartition::Target
        && database.engine == crate::ID
        && database.incarnation.as_ref().is_some_and(|id| !id.is_empty()))
    .then(|| target.telemetry_id().ok())
    .flatten()
}

/// A complete source-owned incarnation is required; a query number or hash alone is never a statement link.
pub fn query_store_query_identity_is_complete(identity: &NativeQueryIdentity) -> bool {
    identity.is_valid()
        && Counter::from_native_decimal(&identity.query_id).is_some()
        && identity
            .qualifiers
            .get("context_settings_id")
            .is_some_and(|value| Counter::from_native_decimal(value).is_some())
        && identity.qualifiers.get("object_id").is_some_and(|value| value.parse::<i64>().is_ok())
        && identity
            .qualifiers
            .get("query_hash")
            .is_some_and(|value| value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && identity
            .qualifiers
            .get("initial_compile_at")
            .is_some_and(|value| value.len() <= 64 && canonical_time(value).is_ok())
}

/// Canonical comparison of the complete native query incarnation; this supplies no source authentication.
pub fn query_store_query_incarnation_key(identity: &NativeQueryIdentity) -> Result<String> {
    if !query_store_query_identity_is_complete(identity) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut canonical = identity.clone();
    let initial = canonical_time(
        canonical
            .qualifiers
            .get("initial_compile_at")
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?,
    )?;
    canonical.qualifiers.insert("initial_compile_at".into(), initial);
    serde_json::to_vec(&canonical)
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueryHistoryOwnerGap {
    UnsupportedSource,
    HistoricalNamespaceUnavailable,
    ReadOwnerUnavailable,
}

pub fn qualify_query_history_owner(
    source: &str,
    target: &CollectionTarget,
    partition: &SourcePartition,
    acquisition_owner: Option<&NativeReadContext>,
) -> std::result::Result<(), QueryHistoryOwnerGap> {
    if source != crate::read_sources::query_store::QUERY_STORE.id || target.engine() != crate::ID {
        return Err(QueryHistoryOwnerGap::UnsupportedSource);
    }
    if query_store_database_namespace(target, partition).is_none() {
        return Err(QueryHistoryOwnerGap::HistoricalNamespaceUnavailable);
    }
    if !acquisition_owner.is_some_and(|context| context.has_qualified_local_owner() && &context.target == target) {
        return Err(QueryHistoryOwnerGap::ReadOwnerUnavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_history_distinguishes_source_namespace_and_acquisition_gaps() {
        let (mut owner, _) = crate::authority::fixture::local();
        let CollectionTarget::Database(database) = &mut owner.target else { panic!("native database fixture") };
        database.incarnation = Some("native-db".into());
        let source = crate::read_sources::query_store::QUERY_STORE.id;
        let qualify = |source, target, acquisition| {
            qualify_query_history_owner(source, target, &SourcePartition::Target, acquisition)
        };
        assert_eq!(qualify(source, &owner.target, Some(&owner)), Ok(()));
        assert_eq!(qualify("other", &owner.target, None), Err(QueryHistoryOwnerGap::UnsupportedSource));
        assert_eq!(qualify(source, &owner.target, None), Err(QueryHistoryOwnerGap::ReadOwnerUnavailable));
        let mut missing = owner.target.clone();
        let CollectionTarget::Database(database) = &mut missing else { panic!("native database fixture") };
        database.incarnation = None;
        assert_eq!(qualify(source, &missing, None), Err(QueryHistoryOwnerGap::HistoricalNamespaceUnavailable));
        let mut wrong = owner.clone();
        let CollectionTarget::Database(database) = &mut wrong.target else { panic!("native database fixture") };
        database.database = "other".into();
        assert_eq!(qualify(source, &owner.target, Some(&wrong)), Err(QueryHistoryOwnerGap::ReadOwnerUnavailable));
    }
}
